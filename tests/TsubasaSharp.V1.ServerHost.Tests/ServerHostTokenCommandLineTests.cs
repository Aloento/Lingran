using TsubasaSharp.V1.Auth;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class ServerHostTokenCommandLineTests
{
    private sealed record CliOutcome(int ExitCode, string Output, string Error);

    private static async Task<CliOutcome> RunAsync(params string[] arguments)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await ServerHostCommandLine.RunAsync(arguments, output, error);
        return new CliOutcome(exitCode, output.ToString(), error.ToString());
    }

    private static string SingleValue(string text, string prefix)
    {
        var line = Assert.Single(text.Split('\n', StringSplitOptions.RemoveEmptyEntries),
            candidate => candidate.StartsWith(prefix, StringComparison.Ordinal));
        return line[prefix.Length..].TrimEnd('\r');
    }

    private static async Task<BearerTokenAuthenticationResult> AuthenticateAsync(string store, string token)
        => await new BearerTokenService(new JsonFileBearerTokenStore(store)).AuthenticateAsync(token);

    private static string SnapshotPath(string store) => Path.Combine(store, JsonFileBearerTokenStore.SnapshotFileName);

    [Fact]
    public async Task Issue_list_revoke_and_rotate_use_auth_store_and_never_store_plaintext()
    {
        using var workspace = new TestDirectory();
        var store = workspace.PathOf("tokens");

        var issue = await RunAsync("token", "issue", "--store", store, "--label", "test-device", "--lifetime-days", "30");
        Assert.Equal(0, issue.ExitCode);
        Assert.Equal(string.Empty, issue.Error);
        var firstSecret = SingleValue(issue.Output, "token: ");
        Assert.True(firstSecret.Length >= 40);
        Assert.Equal(1, issue.Output.Split('\n').Count(line => line.StartsWith("token: ", StringComparison.Ordinal)));
        Assert.Contains("token-note:", issue.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(firstSecret, issue.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(firstSecret, File.ReadAllText(SnapshotPath(store)), StringComparison.Ordinal);
        var firstAuthentication = await AuthenticateAsync(store, firstSecret);
        Assert.True(firstAuthentication.Succeeded);
        var firstId = firstAuthentication.Identity!.TokenId;
        Assert.Contains(firstId.ToString("D"), issue.Output, StringComparison.Ordinal);

        var list = await RunAsync("token", "list", "--store", store);
        Assert.Equal(0, list.ExitCode);
        Assert.Equal(string.Empty, list.Error);
        Assert.Contains("credentials: count=1", list.Output, StringComparison.Ordinal);
        Assert.Contains("credential: id=" + firstId.ToString("D"), list.Output, StringComparison.Ordinal);
        Assert.Contains("label=test-device", list.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(firstSecret, list.Output, StringComparison.Ordinal);

        var revoke = await RunAsync("token", "revoke", "--store", store, "--id", firstId.ToString("D"));
        Assert.Equal(0, revoke.ExitCode);
        Assert.Equal(string.Empty, revoke.Error);
        Assert.Contains("credential: id=" + firstId.ToString("D") + " revoked=true", revoke.Output, StringComparison.Ordinal);
        Assert.False((await AuthenticateAsync(store, firstSecret)).Succeeded);
        Assert.DoesNotContain(firstSecret, revoke.Output, StringComparison.Ordinal);
        var revokeAgain = await RunAsync("token", "revoke", "--store", store, "--id", firstId.ToString("D"));
        Assert.Equal(1, revokeAgain.ExitCode);
        Assert.Contains("not revoked", revokeAgain.Error, StringComparison.Ordinal);

        var secondIssue = await RunAsync("token", "issue", "--store", store, "--label", "rotate-me");
        Assert.Equal(0, secondIssue.ExitCode);
        var oldSecret = SingleValue(secondIssue.Output, "token: ");
        var oldAuthentication = await AuthenticateAsync(store, oldSecret);
        Assert.True(oldAuthentication.Succeeded);
        var oldId = oldAuthentication.Identity!.TokenId;

        var rotate = await RunAsync("token", "rotate", "--store", store, "--id", oldId.ToString("D"), "--lifetime-days", "1");
        Assert.Equal(0, rotate.ExitCode);
        Assert.Equal(string.Empty, rotate.Error);
        var successorSecret = SingleValue(rotate.Output, "token: ");
        Assert.NotEqual(oldSecret, successorSecret);
        Assert.DoesNotContain(oldSecret, rotate.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(successorSecret, rotate.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(successorSecret, File.ReadAllText(SnapshotPath(store)), StringComparison.Ordinal);
        Assert.False((await AuthenticateAsync(store, oldSecret)).Succeeded);
        var successor = await AuthenticateAsync(store, successorSecret);
        Assert.True(successor.Succeeded);
        var successorId = successor.Identity!.TokenId;
        Assert.NotEqual(oldId, successorId);

        var afterRotate = await RunAsync("token", "list", "--store", store);
        Assert.Contains("replacedBy=" + successorId.ToString("D"), afterRotate.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(successorSecret, afterRotate.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(oldSecret, afterRotate.Output, StringComparison.Ordinal);

        var finalRevoke = await RunAsync("token", "revoke", "--store", store, "--id", successorId.ToString("D"));
        Assert.Equal(0, finalRevoke.ExitCode);
        Assert.False((await AuthenticateAsync(store, successorSecret)).Succeeded);
    }

    [Fact]
    public async Task Issue_with_output_writes_protected_file_once_and_does_not_print_plaintext()
    {
        using var workspace = new TestDirectory();
        var store = workspace.PathOf("tokens");
        var outputPath = workspace.PathOf("issued-token.txt");

        var issue = await RunAsync("token", "issue", "--store", store, "--label", "output-device", "--output", outputPath);
        Assert.Equal(0, issue.ExitCode);
        Assert.Equal(string.Empty, issue.Error);
        Assert.Contains("token-output:", issue.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("token: ", issue.Output, StringComparison.Ordinal);
        var secret = File.ReadAllText(outputPath).TrimEnd('\r', '\n');
        Assert.NotEmpty(secret);
        Assert.DoesNotContain(secret, issue.Output, StringComparison.Ordinal);
        Assert.True((await AuthenticateAsync(store, secret)).Succeeded);
        Assert.DoesNotContain(secret, File.ReadAllText(SnapshotPath(store)), StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(outputPath));
        }
    }

    [Fact]
    public async Task Issue_with_existing_output_fails_closed_without_overwriting_and_without_printing_token()
    {
        using var workspace = new TestDirectory();
        var store = workspace.PathOf("tokens");
        var outputPath = workspace.WriteText("existing.txt", "keep-me\n");

        var issue = await RunAsync("token", "issue", "--store", store, "--label", "output-device", "--output", outputPath);
        Assert.Equal(1, issue.ExitCode);
        Assert.Contains("token output file could not be created", issue.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("token: ", issue.Output, StringComparison.Ordinal);
        Assert.Equal("keep-me\n", File.ReadAllText(outputPath));
        Assert.False(Directory.Exists(store));
        foreach (var line in issue.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            Assert.DoesNotContain(line, issue.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Issue_with_unwritable_output_revokes_the_undelivered_credential()
    {
        using var workspace = new TestDirectory();
        var store = workspace.PathOf("tokens");
        var outputPath = Path.Combine(workspace.Root, "missing-output-directory", "token.txt");

        var issue = await RunAsync("token", "issue", "--store", store, "--label", "undelivered", "--output", outputPath);
        Assert.Equal(1, issue.ExitCode);
        Assert.Contains("token output file could not be created", issue.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("token: ", issue.Output, StringComparison.Ordinal);
        Assert.False(File.Exists(outputPath));

        var list = await RunAsync("token", "list", "--store", store);
        Assert.Equal(0, list.ExitCode);
        Assert.Contains("credentials: count=1", list.Output, StringComparison.Ordinal);
        var credential = Assert.Single(list.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries),
            line => line.StartsWith("credential: id=", StringComparison.Ordinal));
        Assert.Contains("revokedAt=", credential, StringComparison.Ordinal);
        Assert.DoesNotContain("revokedAt=none", credential, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rotate_with_unwritable_output_revokes_both_the_old_and_undelivered_credentials()
    {
        using var workspace = new TestDirectory();
        var store = workspace.PathOf("tokens");
        var outputPath = Path.Combine(workspace.Root, "missing-output-directory", "token.txt");

        var issue = await RunAsync("token", "issue", "--store", store, "--label", "initial");
        Assert.Equal(0, issue.ExitCode);
        var oldSecret = SingleValue(issue.Output, "token: ");
        var oldId = (await AuthenticateAsync(store, oldSecret)).Identity!.TokenId;

        var rotate = await RunAsync("token", "rotate", "--store", store, "--id", oldId.ToString("D"), "--output", outputPath);
        Assert.Equal(1, rotate.ExitCode);
        Assert.Contains("token output file could not be created", rotate.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("token: ", rotate.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(oldSecret, rotate.Output, StringComparison.Ordinal);
        Assert.DoesNotContain(oldSecret, rotate.Error, StringComparison.Ordinal);
        Assert.False((await AuthenticateAsync(store, oldSecret)).Succeeded);
        Assert.False(File.Exists(outputPath));

        var list = await RunAsync("token", "list", "--store", store);
        Assert.Equal(0, list.ExitCode);
        Assert.Contains("credentials: count=2", list.Output, StringComparison.Ordinal);
        var credentials = list.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(line => line.StartsWith("credential: id=", StringComparison.Ordinal)).ToArray();
        Assert.Equal(2, credentials.Length);
        Assert.All(credentials, line => Assert.DoesNotContain("revokedAt=none", line, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Invalid_token_arguments_and_missing_store_never_create_a_store_or_echo_a_token()
    {
        using var workspace = new TestDirectory();
        var store = workspace.PathOf("never-created");

        var badDays = await RunAsync("token", "issue", "--store", store, "--label", "x", "--lifetime-days", "0");
        Assert.Equal(2, badDays.ExitCode);
        Assert.False(Directory.Exists(store));
        Assert.DoesNotContain("token: ", badDays.Output, StringComparison.Ordinal);

        var missingLabel = await RunAsync("token", "issue", "--store", store);
        Assert.Equal(2, missingLabel.ExitCode);
        Assert.False(Directory.Exists(store));

        var unknownOption = await RunAsync("token", "issue", "--store", store, "--label", "x", "--token", "plaintext-must-not-appear");
        Assert.Equal(2, unknownOption.ExitCode);
        Assert.DoesNotContain("plaintext-must-not-appear", unknownOption.Error, StringComparison.Ordinal);
        Assert.DoesNotContain("plaintext-must-not-appear", unknownOption.Output, StringComparison.Ordinal);
        Assert.False(Directory.Exists(store));

        var relativeStore = "relative-store-" + Guid.NewGuid().ToString("N");
        var relative = await RunAsync("token", "issue", "--store", relativeStore, "--label", "x");
        Assert.Equal(2, relative.ExitCode);
        Assert.Contains("absolute directory", relative.Error, StringComparison.Ordinal);
        Assert.False(Directory.Exists(relativeStore));

        var relativeOutput = await RunAsync("token", "issue", "--store", store, "--label", "x", "--output", "relative-output.txt");
        Assert.Equal(2, relativeOutput.ExitCode);
        Assert.Contains("absolute file path", relativeOutput.Error, StringComparison.Ordinal);
        Assert.False(Directory.Exists(store));

        var listMissing = await RunAsync("token", "list", "--store", store);
        Assert.Equal(1, listMissing.ExitCode);
        Assert.Contains("does not exist", listMissing.Error, StringComparison.Ordinal);
        Assert.False(Directory.Exists(store));

        var revokeMissing = await RunAsync("token", "revoke", "--store", store, "--id", Guid.NewGuid().ToString("D"));
        Assert.Equal(1, revokeMissing.ExitCode);
        Assert.False(Directory.Exists(store));
    }

    [Fact]
    public async Task Token_cli_roundtrip_through_the_actual_host_process_never_echoes_plaintext()
    {
        using var workspace = new TestDirectory();
        var store = workspace.PathOf("process-tokens");

        var issue = await HostProcess.RunAsync(["token", "issue", "--store", store, "--label", "process-device"]);
        Assert.Equal(0, issue.ExitCode);
        Assert.Equal(string.Empty, issue.StandardError);
        var secret = SingleValue(issue.StandardOutput, "token: ");
        Assert.True((await AuthenticateAsync(store, secret)).Succeeded);
        Assert.DoesNotContain(secret, File.ReadAllText(SnapshotPath(store)), StringComparison.Ordinal);

        var list = await HostProcess.RunAsync(["token", "list", "--store", store]);
        Assert.Equal(0, list.ExitCode);
        Assert.DoesNotContain(secret, list.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, list.StandardError, StringComparison.Ordinal);
        var identity = (await AuthenticateAsync(store, secret)).Identity!;

        var revoke = await HostProcess.RunAsync(["token", "revoke", "--store", store, "--id", identity.TokenId.ToString("D")]);
        Assert.Equal(0, revoke.ExitCode);
        Assert.DoesNotContain(secret, revoke.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, revoke.StandardError, StringComparison.Ordinal);
        Assert.False((await AuthenticateAsync(store, secret)).Succeeded);
    }
}
