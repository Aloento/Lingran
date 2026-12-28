namespace TsubasaSharp.V1.ClientHost.Http2.Tests;

public sealed class Http2EndpointMappingTests
{
    private static async Task<Uri> MapEndpointAsync(
        string endpoint, string? serverName, string lanePath = HttpLaneClientHostOptions.DefaultLanePath)
    {
        HttpLaneNodeBinding binding = await BindAsync(new Uri(endpoint, UriKind.Absolute), serverName, lanePath);
        return binding.Endpoint;
    }

    private static async Task<HttpLaneNodeBinding> BindAsync(
        Uri endpoint, string? serverName, string lanePath = HttpLaneClientHostOptions.DefaultLanePath)
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA, endpoint, serverName));
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));
        var options = new HttpLaneClientHostOptions { LanePath = lanePath };
        return Assert.Single(HttpLaneClientHostComposer.Bind(plan, secrets, options));
    }

    private static HttpLaneBindingException Reject(
        string endpoint, string? serverName, string expectedCode, string lanePath = HttpLaneClientHostOptions.DefaultLanePath) =>
        RejectUri(new Uri(endpoint, UriKind.Absolute), serverName, expectedCode, lanePath);

    private static HttpLaneBindingException RejectUri(
        Uri endpoint, string? serverName, string expectedCode, string lanePath = HttpLaneClientHostOptions.DefaultLanePath)
    {
        ClientHostPlan plan = Http2TestData.Plan(Http2TestData.Node(Http2TestData.NodeA, endpoint, serverName));
        using ClientHostSecrets secrets = Http2TestData.CreateSecrets(
            (Http2TestData.NodeA, Http2TestData.SyntheticToken(), null));
        var options = new HttpLaneClientHostOptions { LanePath = lanePath };
        HttpLaneBindingException error = Assert.Throws<HttpLaneBindingException>(
            () => HttpLaneClientHostComposer.Bind(plan, secrets, options));
        Assert.Equal(expectedCode, error.Code);
        Assert.DoesNotContain(Http2TestData.SyntheticToken(), error.ToString(), StringComparison.Ordinal);
        return error;
    }

    [Fact]
    public async Task Root_endpoint_gets_the_lane_path_without_changing_host_or_default_port()
    {
        Uri mapped = await MapEndpointAsync("https://edge-a.example.com", "edge-a.example.com");

        Assert.Equal("https", mapped.Scheme);
        Assert.Equal("edge-a.example.com", mapped.Host);
        Assert.Equal(443, mapped.Port);
        Assert.Equal("/api/stream", mapped.AbsolutePath);
        Assert.Equal(string.Empty, mapped.Query);
        Assert.Equal(string.Empty, mapped.Fragment);
        Assert.Equal(string.Empty, mapped.UserInfo);
    }

    [Theory]
    [InlineData("https://edge-a.example.com/ts1", "/api/stream", "/ts1/api/stream")]
    [InlineData("https://edge-a.example.com/ts1/", "/api/stream", "/ts1/api/stream")]
    [InlineData("https://edge-a.example.com", "/v1/lane", "/v1/lane")]
    [InlineData("https://edge-a.example.com:9443/base", "/v1/lane/", "/base/v1/lane/")]
    [InlineData("https://edge-a.example.com/a%20b/ts1", "/v1/lane", "/a%20b/ts1/v1/lane")]
    public async Task Existing_path_and_lane_path_are_combined_and_host_and_port_survive(
        string endpoint, string lanePath, string expectedPath)
    {
        Uri mapped = await MapEndpointAsync(endpoint, "edge-a.example.com", lanePath);

        Assert.Equal(expectedPath, mapped.AbsolutePath);
        Assert.Equal("edge-a.example.com", mapped.Host);
        Assert.Equal(new Uri(endpoint).Port, mapped.Port);
        Assert.Equal(string.Empty, mapped.Query);
        Assert.Equal(string.Empty, mapped.Fragment);
        Assert.Equal(string.Empty, mapped.UserInfo);
    }

    [Fact]
    public async Task Non_ascii_lane_path_is_percent_encoded_without_changing_the_endpoint_path()
    {
        Uri mapped = await MapEndpointAsync("https://edge-a.example.com/ts1", "edge-a.example.com", "/v1/lane/\u00e9");

        Assert.Equal("/ts1/v1/lane/%C3%A9", mapped.AbsolutePath);
        Assert.Equal("https://edge-a.example.com/ts1/v1/lane/%C3%A9", mapped.AbsoluteUri);
    }

    [Theory]
    [InlineData("2001:db8::1")]
    [InlineData("[2001:db8::1]")]
    public async Task IPv6_endpoint_host_and_port_are_preserved_and_server_name_can_match(string serverName)
    {
        Uri mapped = await MapEndpointAsync("https://[2001:db8::1]:8443/ts1", serverName, "/v1/lane");

        Assert.Equal("[2001:db8::1]", mapped.Host);
        Assert.Equal(8443, mapped.Port);
        Assert.Equal("/ts1/v1/lane", mapped.AbsolutePath);
        Assert.Equal(UriHostNameType.IPv6, mapped.HostNameType);
    }

    [Theory]
    [InlineData("EDGE-A.EXAMPLE.COM")]
    [InlineData("edge-a.example.com.")]
    public async Task Matching_server_name_is_accepted_case_insensitively(string serverName)
    {
        Uri mapped = await MapEndpointAsync("https://edge-a.example.com/ts1", serverName);

        Assert.Equal("edge-a.example.com", mapped.Host);
        Assert.Equal("/ts1/api/stream", mapped.AbsolutePath);
    }

    [Theory]
    [InlineData("https://b\u00fccher.example/ts1", "b\u00fccher.example")]
    [InlineData("https://b\u00fccher.example/ts1", "xn--bcher-kva.example")]
    [InlineData("https://xn--bcher-kva.example/ts1", "b\u00fccher.example")]
    [InlineData("https://xn--bcher-kva.example/ts1", "XN--BCHER-KVA.EXAMPLE.")]
    public async Task Internationalized_endpoint_and_matching_server_name_are_compared_in_ascii_form(
        string endpoint, string serverName)
    {
        Uri mapped = await MapEndpointAsync(endpoint, serverName);

        Assert.Equal("xn--bcher-kva.example", mapped.IdnHost);
        Assert.Equal("/ts1/api/stream", mapped.AbsolutePath);
    }

    [Theory]
    [InlineData("edge-a.example.com", "edge-b.example.com")]
    [InlineData("edge-a.example.com", "other.example.com")]
    [InlineData("edge-a.example.com", "")]
    public void Mismatched_server_name_is_rejected_as_unsupported(string endpointHost, string serverName)
    {
        Reject("https://" + endpointHost + "/ts1", serverName, HttpLaneBindingErrorCodes.ServerNameUnsupported);
    }

    [Theory]
    [InlineData("http://edge-a.example.com/ts1")]
    [InlineData("http://127.0.0.1:8443/ts1")]
    [InlineData("ftp://edge-a.example.com/ts1")]
    public void Non_https_endpoint_is_rejected_before_any_network_action(string endpoint)
    {
        Reject(endpoint, null, HttpLaneBindingErrorCodes.EndpointNotHttps);
    }

    [Fact]
    public void Relative_endpoint_is_rejected_as_unrepresentable()
    {
        RejectUri(new Uri("/ts1", UriKind.Relative), null, HttpLaneBindingErrorCodes.EndpointInvalid);
    }

    [Theory]
    [InlineData("https://user@edge-a.example.com/ts1", HttpLaneBindingErrorCodes.EndpointUserInfoForbidden)]
    [InlineData("https://user:password@edge-a.example.com/ts1", HttpLaneBindingErrorCodes.EndpointUserInfoForbidden)]
    [InlineData("https://edge-a.example.com/ts1?x=1", HttpLaneBindingErrorCodes.EndpointQueryForbidden)]
    [InlineData("https://edge-a.example.com/ts1?x=1#fragment", HttpLaneBindingErrorCodes.EndpointQueryForbidden)]
    [InlineData("https://edge-a.example.com/ts1#fragment", HttpLaneBindingErrorCodes.EndpointFragmentForbidden)]
    [InlineData("https://edge-a.example.com/ts1?", HttpLaneBindingErrorCodes.EndpointQueryForbidden)]
    [InlineData("https://edge-a.example.com/ts1#", HttpLaneBindingErrorCodes.EndpointFragmentForbidden)]
    public void Userinfo_query_and_fragment_are_rejected_instead_of_discarded(string endpoint, string expectedCode)
    {
        Reject(endpoint, null, expectedCode);
    }

    [Theory]
    [InlineData("https://edge-a.example.com/ts1/../secret")]
    [InlineData("https://edge-a.example.com/ts1/%2e%2e/secret")]
    [InlineData("https://edge-a.example.com/ts1/%2E/secret")]
    [InlineData("https://edge-a.example.com/ts1/%2Fsecret")]
    [InlineData("https://edge-a.example.com/ts1/a%5Cb")]
    [InlineData("https://edge-a.example.com/ts1\\..\\secret")]
    [InlineData("https://edge-a.example.com/ts1/%00secret")]
    public void Unsafe_endpoint_path_is_rejected(string endpoint)
    {
        Reject(endpoint, null, HttpLaneBindingErrorCodes.EndpointPathUnsupported);
    }

    [Theory]
    [InlineData("")]
    [InlineData("api/stream")]
    [InlineData("//host/path")]
    [InlineData("/api//stream")]
    [InlineData("/api/./stream")]
    [InlineData("/api/../stream")]
    [InlineData("/api/%2Fstream")]
    [InlineData("/api\\stream")]
    [InlineData("/api stream")]
    [InlineData("/api?query=1")]
    [InlineData("/api#fragment")]
    public void Unsafe_lane_path_is_rejected(string lanePath)
    {
        Reject("https://edge-a.example.com/ts1", "edge-a.example.com", HttpLaneBindingErrorCodes.InvalidLanePath, lanePath);
    }

    [Fact]
    public void Lane_path_over_the_path_length_limit_is_rejected()
    {
        string lanePath = "/" + new string('a', 2048);
        Reject("https://edge-a.example.com/ts1", "edge-a.example.com", HttpLaneBindingErrorCodes.InvalidLanePath, lanePath);
    }

    [Fact]
    public void Combined_path_over_the_path_length_limit_is_rejected()
    {
        string lanePath = "/" + new string('a', 2047);
        Reject("https://edge-a.example.com/ts1", "edge-a.example.com", HttpLaneBindingErrorCodes.EndpointPathUnsupported, lanePath);
    }
}
