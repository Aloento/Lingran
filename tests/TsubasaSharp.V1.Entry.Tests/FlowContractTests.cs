using System.Net;

namespace TsubasaSharp.V1.Entry.Tests;

public class EntryDestinationTests
{
    [Fact]
    public void Domain_preserves_client_spelling_exactly()
    {
        EntryDestination destination = EntryDestination.FromDomain("Media.Example.Test.", 8443);

        Assert.Equal(EntryTargetKind.Domain, destination.Kind);
        Assert.Equal("Media.Example.Test.", destination.Host);
        Assert.Null(destination.Address);
        Assert.Equal(8443, destination.Port);
        Assert.Equal("Media.Example.Test.:8443", destination.ToString());
    }

    [Fact]
    public void Canonical_numeric_hosts_are_ip_literals_and_never_domains()
    {
        EntryDestination v4 = EntryDestination.FromHost("192.0.2.10", 443);
        EntryDestination v6 = EntryDestination.FromHost("2001:db8::10", 443);

        Assert.Equal(EntryTargetKind.IPv4, v4.Kind);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), v4.Address);
        Assert.Equal("192.0.2.10", v4.Host);
        Assert.Equal(EntryTargetKind.IPv6, v6.Kind);
        Assert.Equal(IPAddress.Parse("2001:db8::10"), v6.Address);
        Assert.Equal("[2001:db8::10]:443", v6.ToString());
    }

    [Fact]
    public void Noncanonical_numeric_spellings_are_preserved_as_domains_not_guessed_as_ips()
    {
        EntryDestination destination = EntryDestination.FromHost("127.1", 80);

        Assert.Equal(EntryTargetKind.Domain, destination.Kind);
        Assert.Equal("127.1", destination.Host);
        Assert.Null(destination.Address);
    }

    [Fact]
    public void Address_destination_string_brackets_ipv6()
    {
        EntryDestination destination = EntryDestination.FromAddress(IPAddress.Parse("2001:db8::20"), 5353);

        Assert.Equal("[2001:db8::20]:5353", destination.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad\0name")]
    [InlineData("bad\nname")]
    public void Domain_rejects_empty_or_control_characters(string host)
    {
        Assert.Throws<ArgumentException>(() => EntryDestination.FromDomain(host, 53));
    }

    [Fact]
    public void Domain_rejects_names_whose_utf8_form_exceeds_the_socks_limit()
    {
        string host = new('a', 256);
        Assert.Throws<ArgumentException>(() => EntryDestination.FromDomain(host, 53));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65536)]
    public void Destinations_reject_out_of_range_ports(int port)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => EntryDestination.FromDomain("example.test", port));
        Assert.Throws<ArgumentOutOfRangeException>(() => EntryDestination.FromAddress(IPAddress.Loopback, port));
    }
}

public class EntryFlowContractTests
{
    [Fact]
    public void Request_exposes_the_original_flow_facts_without_enriching_them()
    {
        EntryDestination destination = EntryDestination.FromDomain("Media.Example.Test.", 443);
        var source = new IPEndPoint(IPAddress.Loopback, 41001);
        var listener = new IPEndPoint(IPAddress.Loopback, 7890);
        var request = new EntryFlowRequest(
            EntryProtocol.HttpConnect,
            EntryTransportProtocol.Tcp,
            destination,
            source,
            listener);

        Assert.Equal(EntryProtocol.HttpConnect, request.Protocol);
        Assert.Equal(EntryTransportProtocol.Tcp, request.Transport);
        Assert.Same(destination, request.Destination);
        Assert.Equal(EntryTargetKind.Domain, request.TargetKind);
        Assert.Equal("Media.Example.Test.", request.Host);
        Assert.Null(request.DestinationAddress);
        Assert.Equal(443, request.DestinationPort);
        Assert.Equal(source, request.SourceEndPoint);
        Assert.Equal(listener, request.ListenerEndPoint);
        Assert.NotSame(source, request.SourceEndPoint);
        Assert.NotSame(listener, request.ListenerEndPoint);
    }

    [Fact]
    public void Request_copies_endpoints_so_later_caller_mutation_cannot_change_flow_facts()
    {
        var source = new IPEndPoint(IPAddress.Loopback, 41001);
        var listener = new IPEndPoint(IPAddress.Loopback, 7890);
        var request = new EntryFlowRequest(
            EntryProtocol.Socks5Connect,
            EntryTransportProtocol.Tcp,
            EntryDestination.FromAddress(IPAddress.Parse("192.0.2.10"), 80),
            source,
            listener);

        source.Port = 1;
        listener.Port = 2;

        Assert.Equal(41001, request.SourceEndPoint.Port);
        Assert.Equal(7890, request.ListenerEndPoint.Port);
    }

    [Theory]
    [InlineData(EntryProtocol.Socks5Connect, EntryTransportProtocol.Udp)]
    [InlineData(EntryProtocol.HttpConnect, EntryTransportProtocol.Udp)]
    [InlineData(EntryProtocol.Socks5UdpAssociate, EntryTransportProtocol.Tcp)]
    public void Request_rejects_protocol_transport_mismatch(EntryProtocol protocol, EntryTransportProtocol transport)
    {
        Assert.Throws<ArgumentException>(() => new EntryFlowRequest(
            protocol,
            transport,
            EntryDestination.FromAddress(IPAddress.Loopback, 80),
            new IPEndPoint(IPAddress.Loopback, 1234),
            new IPEndPoint(IPAddress.Loopback, 7890)));
    }

    [Fact]
    public void Dispatch_failure_carries_only_a_closed_failure_category()
    {
        var exception = new EntryFlowDispatchException(EntryFlowFailure.Timeout);

        Assert.Equal(EntryFlowFailure.Timeout, exception.Failure);
        Assert.Throws<ArgumentOutOfRangeException>(() => new EntryFlowDispatchException((EntryFlowFailure)999));
    }
}