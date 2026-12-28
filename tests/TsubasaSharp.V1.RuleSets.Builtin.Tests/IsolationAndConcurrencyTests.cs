using System.Reflection;
using System.Runtime.Loader;
using TsubasaSharp.V1.RuleSets;

namespace TsubasaSharp.V1.RuleSets.Builtin.Tests;

public class IsolationAndConcurrencyTests
{
    [Fact]
    public async Task IsolatedTemporaryCopy_InitializesOnceUnderConcurrentFirstUse()
    {
        string tempDirectory = Path.Combine(
            Path.GetTempPath(),
            "TsubasaSharp.V1.RuleSets.Builtin.Tests." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDirectory);
        TempFileLoadContext context = new(tempDirectory);
        try
        {
            Assembly originalCore = typeof(CompiledRuleSet).Assembly;
            Assembly originalBuiltin = typeof(BuiltinRuleSets).Assembly;
            string copiedCore = CopyAssemblyTo(originalCore, tempDirectory);
            string copiedBuiltin = CopyAssemblyTo(originalBuiltin, tempDirectory);
            Assert.Equal(TestAssets.Sha256Hex(File.ReadAllBytes(originalCore.Location)), TestAssets.Sha256Hex(File.ReadAllBytes(copiedCore)));
            Assert.Equal(TestAssets.Sha256Hex(File.ReadAllBytes(originalBuiltin.Location)), TestAssets.Sha256Hex(File.ReadAllBytes(copiedBuiltin)));

            using MemoryStream builtinBytes = new(File.ReadAllBytes(copiedBuiltin));
            Assembly loaded = context.LoadFromStream(builtinBytes);
            Assert.NotSame(originalBuiltin, loaded);
            Assert.Equal(19, loaded.GetManifestResourceNames().Length);

            Type catalogType = loaded.GetType("TsubasaSharp.V1.RuleSets.Builtin.BuiltinRuleSetCatalog", throwOnError: true)!;
            MethodInfo openDefault = catalogType.GetMethod("OpenDefault", BindingFlags.Public | BindingFlags.Static)!;
            MethodInfo getSet = catalogType.GetMethod("Get", BindingFlags.Public | BindingFlags.Instance, [typeof(string)])!;
            PropertyInfo countProperty = catalogType.GetProperty("Count")!;
            PropertyInfo releaseProperty = catalogType.GetProperty("ReleaseId")!;

            const int workerCount = 24;
            using Barrier gate = new(workerCount);
            Task<(object Catalog, object[] Sets)>[] workers = new Task<(object Catalog, object[] Sets)>[workerCount];
            for (int worker = 0; worker < workerCount; worker++)
            {
                workers[worker] = Task.Run(() =>
                {
                    gate.SignalAndWait(TimeSpan.FromSeconds(30));
                    object catalog = openDefault.Invoke(null, null)!;
                    Assert.Equal(16, Assert.IsType<int>(countProperty.GetValue(catalog)));
                    Assert.Equal(ReleaseContract.ReleaseId, Assert.IsType<string>(releaseProperty.GetValue(catalog)));
                    object[] sets = new object[16];
                    for (int i = 0; i < sets.Length; i++)
                    {
                        sets[i] = getSet.Invoke(catalog, [ReleaseContract.SetIds[i]])!;
                    }

                    return (catalog, sets);
                });
            }

            (object Catalog, object[] Sets)[] results = await Task.WhenAll(workers);
            for (int worker = 0; worker < results.Length; worker++)
            {
                Assert.Same(results[0].Catalog, results[worker].Catalog);
                Assert.Equal(16, results[worker].Sets.Length);
                for (int i = 0; i < results[worker].Sets.Length; i++)
                {
                    Assert.Same(results[0].Sets[i], results[worker].Sets[i]);
                }
            }

            Type compiledType = results[0].Sets[0].GetType();
            PropertyInfo rulesProperty = compiledType.GetProperty("Rules")!;
            for (int i = 0; i < ReleaseContract.Sets.Length; i++)
            {
                object set = results[0].Sets[i];
                Assert.Equal(compiledType, set.GetType());
                Assert.NotSame(originalCore, set.GetType().Assembly);
                object rules = rulesProperty.GetValue(set)!;
                int ruleCount = Assert.IsType<int>(rules.GetType().GetProperty("Count")!.GetValue(rules));
                Assert.Equal(ReleaseContract.Sets[i].Rules, ruleCount);
            }
        }
        finally
        {
            context.Unload();
            Directory.Delete(tempDirectory, recursive: true);
        }
    }

    [Fact]
    public void ParallelMatchesAndLookups_OnDefaultCatalog_AreStable()
    {
        BuiltinRuleSetCatalog catalog = BuiltinRuleSetCatalog.OpenDefault();
        (string Id, string Domain, int RuleIndex)[] samples =
        [
            ("airlane-cn", "probe.alibaba", 0),
            // privacy-scan: allow-next-line domain.fqdn reason="Canonical built-in GFW positive fixture; not a deployed or probed endpoint"
            ("airlane-gfw", "wildcardprobe.tuzaijidi.com", 1),
            ("airlane-ai", "ai-gateway.vercel.sh", 0),
            ("airlane-private", "probe.example", 0),
        ];

        Parallel.For(0, 2048, iteration =>
        {
            (string id, string domain, int ruleIndex) = samples[iteration % samples.Length];
            CompiledRuleSet ruleSet = BuiltinRuleSets.Get(id);
            RuleSetMatchResult result = ruleSet.Match(new MatchFacts { Domain = domain });
            Assert.Equal(MatchOutcome.Matched, result.Outcome);
            Assert.Equal(ruleIndex, result.RuleIndex);
            Assert.Equal(0, result.SkippedRules);
            Assert.Same(ruleSet, BuiltinRuleSetCatalog.OpenDefault().Get(id));
            Assert.Same(catalog, BuiltinRuleSetCatalog.OpenDefault());
        });
    }

    private static string CopyAssemblyTo(Assembly assembly, string directory)
    {
        string source = assembly.Location;
        Assert.False(string.IsNullOrEmpty(source));
        string destination = Path.Combine(directory, Path.GetFileName(source));
        File.Copy(source, destination);
        return destination;
    }

    private sealed class TempFileLoadContext(string directory)
        : AssemblyLoadContext(name: "TsubasaSharp.V1.RuleSets.Builtin.IsolatedTest", isCollectible: true)
    {
        protected override Assembly? Load(AssemblyName assemblyName)
        {
            if (assemblyName.Name is not ("TsubasaSharp.V1.RuleSets.Builtin" or "TsubasaSharp.V1.RuleSets"))
            {
                return null;
            }

            string path = Path.Combine(directory, assemblyName.Name + ".dll");
            using MemoryStream bytes = new(File.ReadAllBytes(path));
            return LoadFromStream(bytes);
        }
    }
}
