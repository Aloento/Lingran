namespace TsubasaSharp.KernelGateway;

/// <summary>Chooses the gateway backend and records why an explicit or automatic request fell back.</summary>
public static class KernelGatewayActivationSelector
{
    /// <summary>Selects against a supplied capability probe and runtime factory (used for tests and composition).</summary>
    public static KernelGatewayActivation Select(KernelGatewayMode requestedMode, KernelGatewayCapability capability,
        Func<IKernelGatewayRuntime> createRuntime)
    {
        ArgumentNullException.ThrowIfNull(capability);
        ArgumentNullException.ThrowIfNull(createRuntime);
        if (requestedMode is not (KernelGatewayMode.Userspace or KernelGatewayMode.Kernel or KernelGatewayMode.Auto))
            throw new ArgumentOutOfRangeException(nameof(requestedMode));
        if (requestedMode == KernelGatewayMode.Userspace)
            return KernelGatewayActivation.ForUserspace(requestedMode, capability);
        if (capability.Available)
        {
            IKernelGatewayRuntime runtime = createRuntime();
            return new KernelGatewayActivation(requestedMode, KernelGatewayBackend.Kernel, capability, null, runtime);
        }
        string reason = capability.UnavailableReason ?? "kernel gateway capability probe reported unavailable";
        // A kernel request is strict on Linux: do not silently degrade an operator's explicit choice.
        if (requestedMode == KernelGatewayMode.Kernel && capability.IsLinux)
            throw new KernelGatewayException("Kernel gateway was selected but is unavailable: " + reason);
        return KernelGatewayActivation.ForUserspace(requestedMode, capability,
            requestedMode == KernelGatewayMode.Kernel
                ? "kernel gateway is unavailable on this non-Linux host; using the userspace gateway: " + reason
                : "kernel gateway is unavailable; using the userspace gateway: " + reason);
    }

    /// <summary>Probes this process and constructs a real runtime when kernel or auto mode is usable.</summary>
    public static KernelGatewayActivation Select(KernelGatewayMode requestedMode, KernelGatewaySettings settings,
        KernelGatewayNetworks networks)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(networks);
        return Select(requestedMode, KernelGatewayCapabilities.Probe(),
            () => new KernelGatewayRuntime(settings, networks));
    }
}
