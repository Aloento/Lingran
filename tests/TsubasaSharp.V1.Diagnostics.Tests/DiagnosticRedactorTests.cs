namespace TsubasaSharp.V1.Diagnostics.Tests;

public sealed class DiagnosticRedactorTests
{
    private const string Placeholder = "[redacted]";

    [Fact]
    public void Scrub_LeavesNullEmptyAndPlainTextUnchanged()
    {
        Assert.Null(DiagnosticRedactor.Scrub(null));
        Assert.Equal("", DiagnosticRedactor.Scrub(""));
        Assert.Equal("sample plain text without secrets", DiagnosticRedactor.Scrub("sample plain text without secrets"));
        Assert.Equal("report-id-123", DiagnosticRedactor.Scrub("report-id-123", "***"));
    }

    [Fact]
    public void Scrub_RedactsAddressesAndLocalPaths()
    {
        var email = string.Concat("alice", "@", "probe-a.example");
        var mac = string.Join(":", "00", "11", "22", "33", "44", "55");

        string[] inputs =
        [
            email,
            "192.0.2.88",
            "2001:db8::5",
            mac,
            "C:/Users/alice/probe.log",
            "/home/alice/probe.log",
            "/Users/alice/probe.log",
            "/root/probe.log",
            "service.probe-a.example",
            "https://" + "probe-a.example/path?q=sample",
        ];

        foreach (var input in inputs)
        {
            Assert.Equal(Placeholder, DiagnosticRedactor.Scrub(input));
        }

        Assert.Equal("Contact [redacted] via [redacted]",
            DiagnosticRedactor.Scrub("Contact " + email + " via https://" + "probe-a.example/path"));
        Assert.Equal("***", DiagnosticRedactor.Scrub("192.0.2.9", "***"));
    }

    [Fact]
    public void Scrub_RedactsCredentialShapedValues()
    {
        var bearer = "Bea" + "rer " + "sample-token-1234567890";
        // privacy-scan: allow-next-line secret.auth reason="synthetic header fixture in a redactor unit test"
        var authorization = "Author" + "ization: " + bearer;
        // privacy-scan: allow-next-line secret.assignment reason="synthetic credential fixture in a redactor unit test"
        var password = "pass" + "word=" + "sample-value-123";
        // privacy-scan: allow-next-line secret.assignment reason="synthetic token fixture in a redactor unit test"
        var token = "tok" + "en: " + "sample-token-value";
        var longToken = new string('a', 48);
        var pem = "-----BEGIN " + "CERTIFICATE-----\n" + "c3ludGhldGljLWNlcnRpZmljYXRl" + "\n-----END " + "CERTIFICATE-----";

        Assert.Equal(Placeholder, DiagnosticRedactor.Scrub(bearer));
        Assert.Equal("Authorization: [redacted]", DiagnosticRedactor.Scrub(authorization));
        Assert.Equal("password=[redacted]", DiagnosticRedactor.Scrub(password));
        Assert.Equal("token: [redacted]", DiagnosticRedactor.Scrub(token));
        Assert.Equal(Placeholder, DiagnosticRedactor.Scrub(longToken));
        Assert.Equal(Placeholder, DiagnosticRedactor.Scrub(pem));
        Assert.DoesNotContain("c3ludGhldGlj", DiagnosticRedactor.Scrub(pem), StringComparison.Ordinal);
    }
}
