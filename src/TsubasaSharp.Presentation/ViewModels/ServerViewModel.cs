using System.Collections.ObjectModel;
using System.Runtime.CompilerServices;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Presentation.Localization;

namespace TsubasaSharp.Presentation;

/// <summary>Editable row in the named-peer credential table.</summary>
public sealed class ServerPeerViewModel : ObservableObject
{
    private readonly Action _changed;
    private string _name;
    private string _password;
    private string _allowedClientPrefixes;

    public ServerPeerViewModel(ServerPeerDraft peer, Action changed)
    {
        ArgumentNullException.ThrowIfNull(peer);
        _changed = changed;
        _name = peer.Name;
        _password = peer.Password;
        _allowedClientPrefixes = string.Join(Environment.NewLine, peer.AllowedClientPrefixes);
        RemoveCommand = new RelayCommand(() => RemoveRequested?.Invoke(this));
    }

    public string Name { get => _name; set => Set(ref _name, value); }
    public string Password { get => _password; set => Set(ref _password, value); }
    public string AllowedClientPrefixes { get => _allowedClientPrefixes; set => Set(ref _allowedClientPrefixes, value); }
    public RelayCommand RemoveCommand { get; }
    public event Action<ServerPeerViewModel>? RemoveRequested;

    public ServerPeerDraft ToDraft() => new()
    {
        Name = Name,
        Password = Password,
        AllowedClientPrefixes = ParseLines(AllowedClientPrefixes),
    };

    private void Set(ref string field, string value, [CallerMemberName] string? propertyName = null)
    {
        if (SetProperty(ref field, value ?? string.Empty, propertyName))
            _changed();
    }

    internal static IReadOnlyList<string> ParseLines(string? text) =>
        (text ?? string.Empty)
            .Split(['\n', '\r', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(item => item.Length > 0)
            .ToArray();
}

/// <summary>Server configuration editor and owner of the local serve lifecycle for the desktop shell.</summary>
public sealed class ServerViewModel : ObservableObject, IDisposable
{
    private readonly IServerWorkspaceService _service;
    private readonly LocalizationService _loc;
    private string _name = string.Empty;
    private bool _useSharedPassword;
    private string _password = string.Empty;
    private string _advertiseHost = string.Empty;
    private string _advertisePort = string.Empty;
    private string _listenHost = string.Empty;
    private string _listenPort = string.Empty;
    private string _listenPortEnd = string.Empty;
    private string _transport = "udp";
    private bool _streams;
    private string _fecGeneration = string.Empty;
    private string _fecRepairs = string.Empty;
    private bool _harq;
    private bool _reorder;
    private bool _firewall = true;
    private string _allowedNetworksText = string.Empty;
    private string _clientNetworksText = string.Empty;
    private string _localAddressesText = string.Empty;
    private string _dnsUpstreamText = string.Empty;
    private string _maxPacketBytes = string.Empty;
    private string _maxSessions = string.Empty;
    private string _maxDeclaredPrefixesPerClient = string.Empty;
    private bool _enableIpv6;
    private bool _clientToClient;
    private string? _configPath;
    private bool _isDirty;
    private bool _bulkUpdating;
    private bool _busy;
    private string _feedbackText = string.Empty;
    private bool _hasErrorFeedback;
    private bool _hasSuccessFeedback;
    private string? _feedbackKey;
    private ServerProcessState _processState = ServerProcessState.Stopped;
    private string? _processMessage;
    private string _logText = string.Empty;
    private ServerWorkspaceSnapshot _snapshot;
    private long _lastLogSequence;
    private long _clearedThrough;
    private bool _disposed;
    private Func<bool>? _pendingDiscard;

    public ServerViewModel(IServerWorkspaceService service, LocalizationService loc)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _loc = loc ?? throw new ArgumentNullException(nameof(loc));
        Peers = new ObservableCollection<ServerPeerViewModel>();
        _snapshot = service.Snapshot;
        TuningEditor = new TuningEditorViewModel(_loc);
        TuningEditor.Changed += OnTuningEditorChanged;
        NewCommand = new RelayCommand(RequestNew, () => !_busy && CanEditConfig);
        ValidateCommand = new RelayCommand(() => ValidateDraft(), () => !_busy && CanEditConfig);
        StartCommand = new AsyncRelayCommand(StartAsync, () => CanStart);
        StopCommand = new AsyncRelayCommand(StopAsync, () => CanStop);
        AddPeerCommand = new RelayCommand(AddPeer, () => !_busy && CanEditConfig);
        ClearLogsCommand = new RelayCommand(ClearLogDisplay, () => LogText.Length > 0);
        ConfirmDiscardCommand = new RelayCommand(ConfirmDiscard, () => _pendingDiscard is not null && !_busy);
        CancelDiscardCommand = new RelayCommand(CancelDiscard, () => _pendingDiscard is not null && !_busy);
        _service.Changed += OnServiceChanged;
        ApplyDraft(service.CreateDefault());
        IsDirty = true;
        ApplySnapshot(_snapshot);
        _loc.LanguageChanged += OnLanguageChanged;
    }

    public LocalizationService Localization => _loc;
    public string ConfigPath => _configPath ?? string.Empty;
    public bool HasConfigPath => !string.IsNullOrEmpty(_configPath);
    public string ConfigPathDisplay => HasConfigPath ? ConfigPath : _loc[LocKeys.ServerConfigUnnamed];
    public string SuggestedConfigFileName => string.IsNullOrWhiteSpace(Name) ? "server.json" : SafeFileName(Name) + ".json";
    public bool IsDirty { get => _isDirty; private set { if (SetProperty(ref _isDirty, value)) RefreshCommands(); } }
    public bool IsBusy => _busy;
    public bool UseSharedPassword
    {
        get => _useSharedPassword;
        set { if (SetField(ref _useSharedPassword, value)) RaisePropertyChanged(nameof(CanEditSharedPassword)); }
    }
    public bool CanEditSharedPassword => UseSharedPassword;
    public string Name { get => _name; set => SetField(ref _name, value); }
    public string Password { get => _password; set => SetField(ref _password, value); }
    public string AdvertiseHost { get => _advertiseHost; set => SetField(ref _advertiseHost, value); }
    public string AdvertisePort { get => _advertisePort; set => SetField(ref _advertisePort, value); }
    public string ListenHost { get => _listenHost; set => SetField(ref _listenHost, value); }
    public string ListenPort { get => _listenPort; set => SetField(ref _listenPort, value); }
    public string ListenPortEnd { get => _listenPortEnd; set => SetField(ref _listenPortEnd, value); }
    public string Transport { get => _transport; set => SetField(ref _transport, value); }
    public IReadOnlyList<string> TransportOptions { get; } = ["udp", "faketcp", "auto"];
    public bool Streams { get => _streams; set => SetField(ref _streams, value); }
    /// <summary>Shared catalog-driven editor for every TuningOptions field.</summary>
    public TuningEditorViewModel TuningEditor { get; }
    public bool Firewall { get => _firewall; set => SetField(ref _firewall, value); }
    public string FecGeneration { get => _fecGeneration; set => SetField(ref _fecGeneration, value); }
    public string FecRepairs { get => _fecRepairs; set => SetField(ref _fecRepairs, value); }
    public bool Harq { get => _harq; set => SetField(ref _harq, value); }
    public bool Reorder { get => _reorder; set => SetField(ref _reorder, value); }
    public ObservableCollection<ServerPeerViewModel> Peers { get; }
    public string AllowedNetworksText { get => _allowedNetworksText; set => SetField(ref _allowedNetworksText, value); }
    public string ClientNetworksText { get => _clientNetworksText; set => SetField(ref _clientNetworksText, value); }
    public string LocalAddressesText { get => _localAddressesText; set => SetField(ref _localAddressesText, value); }
    public string DnsUpstreamText { get => _dnsUpstreamText; set => SetField(ref _dnsUpstreamText, value); }
    public string MaxPacketBytes { get => _maxPacketBytes; set => SetField(ref _maxPacketBytes, value); }
    public string MaxSessions { get => _maxSessions; set => SetField(ref _maxSessions, value); }
    public string MaxDeclaredPrefixesPerClient { get => _maxDeclaredPrefixesPerClient; set => SetField(ref _maxDeclaredPrefixesPerClient, value); }
    public bool EnableIpv6 { get => _enableIpv6; set => SetField(ref _enableIpv6, value); }
    public bool ClientToClient { get => _clientToClient; set => SetField(ref _clientToClient, value); }

    public string FeedbackText { get => _feedbackText; private set => SetProperty(ref _feedbackText, value); }
    public bool HasErrorFeedback { get => _hasErrorFeedback; private set => SetProperty(ref _hasErrorFeedback, value); }
    public bool HasSuccessFeedback { get => _hasSuccessFeedback; private set => SetProperty(ref _hasSuccessFeedback, value); }
    public ServerProcessState ProcessState { get => _processState; private set { if (SetProperty(ref _processState, value)) RaiseProcessProperties(); } }
    public string ProcessStateText => _loc[ProcessState switch
    {
        ServerProcessState.Starting => LocKeys.ServerStateStarting,
        ServerProcessState.Running => LocKeys.ServerStateRunning,
        ServerProcessState.Failed => LocKeys.ServerStateFailed,
        _ => LocKeys.ServerStateStopped,
    }];
    public string ProcessMessage => _processMessage ?? string.Empty;
    public bool HasProcessMessage => !string.IsNullOrEmpty(_processMessage);
    public string LogText { get => _logText; private set { if (SetProperty(ref _logText, value)) { ClearLogsCommand.NotifyCanExecuteChanged(); RaisePropertyChanged(nameof(HasNoLogs)); } } }
    public bool HasLogs => LogText.Length > 0;
    public bool HasNoLogs => LogText.Length == 0;
    public bool HasPeers => Peers.Count > 0;
    public bool HasNoPeers => Peers.Count == 0;
    public bool IsRunning => ProcessState == ServerProcessState.Running;
    public bool IsStopped => ProcessState == ServerProcessState.Stopped;
    public bool CanEditConfig => !_busy && ProcessState is not (ServerProcessState.Starting or ServerProcessState.Running);
    public bool CanStart => !_busy && HasConfigPath && !IsDirty && ProcessState is not (ServerProcessState.Starting or ServerProcessState.Running);
    public bool CanStop => !_busy && ProcessState is ServerProcessState.Starting or ServerProcessState.Running;
    public bool HasPendingDiscard => _pendingDiscard is not null;
    public string PendingDiscardTitle => _loc[LocKeys.ServerDiscardTitle];
    public string PendingDiscardBody => _loc[LocKeys.ServerDiscardBody];

    public RelayCommand NewCommand { get; }
    public RelayCommand ValidateCommand { get; }
    public AsyncRelayCommand StartCommand { get; }
    public AsyncRelayCommand StopCommand { get; }
    public RelayCommand AddPeerCommand { get; }
    public RelayCommand ClearLogsCommand { get; }
    public RelayCommand ConfirmDiscardCommand { get; }
    public RelayCommand CancelDiscardCommand { get; }

    /// <summary>Loads a config into the editor. A failed load keeps the previous draft and path intact.</summary>
    public bool Open(string path)
    {
        if (_busy || !CanEditConfig)
            return false;
        try
        {
            ServerConfigDraft draft = _service.Load(path);
            ApplyDraft(draft);
            _configPath = Path.GetFullPath(path);
            RaisePropertyChanged(nameof(ConfigPath));
            RaisePropertyChanged(nameof(HasConfigPath));
            RaisePropertyChanged(nameof(ConfigPathDisplay));
            IsDirty = false;
            SetLocalFeedback(LocKeys.ServerConfigLoadSuccess, error: false);
            return true;
        }
        catch (Exception ex)
        {
            SetFeedback(ex.Message, error: true);
            return false;
        }
    }

    /// <summary>Opens a picked config immediately, or asks before discarding unsaved edits.</summary>
    public void RequestOpen(string path)
    {
        if (_busy || !CanEditConfig)
            return;
        if (!IsDirty)
        {
            Open(path);
            return;
        }
        SetPendingDiscard(() => Open(path));
    }

    /// <summary>Loads local defaults immediately, or asks before discarding unsaved edits.</summary>
    public void RequestNew()
    {
        if (_busy || !CanEditConfig)
            return;
        if (!IsDirty)
        {
            BeginNew();
            return;
        }
        SetPendingDiscard(() => { BeginNew(); return true; });
    }

    public void ConfirmDiscard()
    {
        Func<bool>? action = _pendingDiscard;
        if (_busy || action is null)
            return;
        ClearPendingDiscard();
        action();
    }

    public void CancelDiscard()
    {
        if (!_busy)
            ClearPendingDiscard();
    }

    public void BeginNew()
    {
        if (_busy || !CanEditConfig)
            return;
        ClearPendingDiscard();
        ApplyDraft(_service.CreateDefault());
        _configPath = null;
        RaisePropertyChanged(nameof(ConfigPath));
        RaisePropertyChanged(nameof(HasConfigPath));
        RaisePropertyChanged(nameof(ConfigPathDisplay));
        IsDirty = true;
        SetLocalFeedback(LocKeys.ServerConfigNewDefaults, error: false);
        RefreshCommands();
    }

    public async Task<bool> SaveAsync(string path)
    {
        if (_busy || !CanEditConfig)
            return false;
        try
        {
            ServerConfigDraft draft = BuildDraft();
            _service.Save(path, draft, overwrite: true);
            _configPath = Path.GetFullPath(path);
            RaisePropertyChanged(nameof(ConfigPath));
            RaisePropertyChanged(nameof(HasConfigPath));
            RaisePropertyChanged(nameof(ConfigPathDisplay));
            IsDirty = false;
            ClearPendingDiscard();
            SetLocalFeedback(LocKeys.ServerConfigSaveSuccess, error: false);
            await Task.CompletedTask;
            return true;
        }
        catch (Exception ex)
        {
            SetFeedback(ex.Message, error: true);
            return false;
        }
    }

    public bool ValidateDraft()
    {
        if (_busy || !CanEditConfig)
            return false;
        try
        {
            _service.Validate(BuildDraft());
            SetLocalFeedback(LocKeys.ServerConfigValidationSuccess, error: false);
            return true;
        }
        catch (Exception ex)
        {
            SetFeedback(ex.Message, error: true);
            return false;
        }
    }

    public void AddPeer()
    {
        if (_busy || !CanEditConfig)
            return;
        ClearPendingDiscard();
        var peer = new ServerPeerViewModel(new ServerPeerDraft { Name = string.Empty, Password = string.Empty, AllowedClientPrefixes = Array.Empty<string>() }, MarkPeerDirty);
        peer.RemoveRequested += RemovePeer;
        Peers.Add(peer);
        RaisePropertyChanged(nameof(HasPeers));
        RaisePropertyChanged(nameof(HasNoPeers));
        MarkDirty();
    }

    public void RemovePeer(ServerPeerViewModel peer)
    {
        if (_busy || !CanEditConfig || !Peers.Remove(peer))
            return;
        ClearPendingDiscard();
        peer.RemoveRequested -= RemovePeer;
        RaisePropertyChanged(nameof(HasPeers));
        RaisePropertyChanged(nameof(HasNoPeers));
        MarkDirty();
    }

    public async Task StartAsync()
    {
        if (!CanStart || _configPath is null)
            return;
        SetBusy(true);
        SetFeedback(string.Empty, error: false);
        try
        {
            await _service.StartAsync(_configPath).ConfigureAwait(true);
            ApplySnapshot(_service.Snapshot);
        }
        catch (Exception ex)
        {
            ApplySnapshot(_service.Snapshot);
            if (!HasErrorFeedback)
                SetFeedback(ex.Message, error: true);
        }
        finally
        {
            SetBusy(false);
        }
    }

    public async Task StopAsync()
    {
        if (!CanStop)
            return;
        SetBusy(true);
        try
        {
            await _service.StopAsync().ConfigureAwait(true);
            ApplySnapshot(_service.Snapshot);
        }
        catch (Exception ex)
        {
            ApplySnapshot(_service.Snapshot);
            SetFeedback(ex.Message, error: true);
        }
        finally
        {
            SetBusy(false);
        }
    }

    public void ClearLogDisplay()
    {
        _clearedThrough = _lastLogSequence;
        LogText = string.Empty;
        RaisePropertyChanged(nameof(HasLogs));
    }

    public void ReportPickerUnavailable() => SetLocalFeedback(LocKeys.ServerConfigPickerUnavailable, error: true);

    public void RefreshLocalization()
    {
        if (_feedbackKey is not null)
            FeedbackText = _loc[_feedbackKey];
        RaiseAllPropertiesChanged();
        RefreshCommands();
    }

    private ServerConfigDraft BuildDraft()
    {
        if (!TuningEditor.TryBuild(out TuningOptions? tuning, out string? tuningError))
            throw new ArgumentException(tuningError ?? "Tuning settings are invalid.");
        return new ServerConfigDraft
        {
            Name = Name,
            UseSharedPassword = UseSharedPassword,
            Password = Password,
            AdvertiseHost = AdvertiseHost,
            AdvertisePort = AdvertisePort,
            ListenHost = ListenHost,
            ListenPort = ListenPort,
            ListenPortEnd = ListenPortEnd,
            Transport = Transport,
            Streams = Streams,
            FecGeneration = FecGeneration,
            FecRepairs = FecRepairs,
            Harq = Harq,
            Reorder = Reorder,
            Firewall = Firewall,
            Tuning = tuning,
            Peers = Peers.Select(peer => peer.ToDraft()).ToArray(),
            Gateway = new ServerGatewayDraft
            {
                AllowedNetworks = ServerPeerViewModel.ParseLines(AllowedNetworksText),
                ClientNetworks = ServerPeerViewModel.ParseLines(ClientNetworksText),
                LocalAddresses = ServerPeerViewModel.ParseLines(LocalAddressesText),
                DnsUpstream = ServerPeerViewModel.ParseLines(DnsUpstreamText),
                MaxPacketBytes = MaxPacketBytes,
                MaxSessions = MaxSessions,
                MaxDeclaredPrefixesPerClient = MaxDeclaredPrefixesPerClient,
                EnableIpv6 = EnableIpv6,
                ClientToClient = ClientToClient,
            },
        };
    }

    private void ApplyDraft(ServerConfigDraft draft)
    {
        _bulkUpdating = true;
        try
        {
            Name = draft.Name;
            UseSharedPassword = draft.UseSharedPassword;
            Password = draft.Password;
            AdvertiseHost = draft.AdvertiseHost;
            AdvertisePort = draft.AdvertisePort;
            ListenHost = draft.ListenHost;
            ListenPort = draft.ListenPort;
            ListenPortEnd = draft.ListenPortEnd;
            Transport = draft.Transport;
            Streams = draft.Streams;
            FecGeneration = draft.FecGeneration;
            FecRepairs = draft.FecRepairs;
            Harq = draft.Harq;
            Reorder = draft.Reorder;
            Firewall = draft.Firewall;
            TuningEditor.Load(draft.Tuning);
            Peers.Clear();
            foreach (ServerPeerDraft peer in draft.Peers)
            {
                var row = new ServerPeerViewModel(peer, MarkPeerDirty);
                row.RemoveRequested += RemovePeer;
                Peers.Add(row);
            }
            RaisePropertyChanged(nameof(HasPeers));
            RaisePropertyChanged(nameof(HasNoPeers));
            AllowedNetworksText = string.Join(Environment.NewLine, draft.Gateway.AllowedNetworks);
            ClientNetworksText = string.Join(Environment.NewLine, draft.Gateway.ClientNetworks);
            LocalAddressesText = string.Join(Environment.NewLine, draft.Gateway.LocalAddresses);
            DnsUpstreamText = string.Join(Environment.NewLine, draft.Gateway.DnsUpstream);
            MaxPacketBytes = draft.Gateway.MaxPacketBytes;
            MaxSessions = draft.Gateway.MaxSessions;
            MaxDeclaredPrefixesPerClient = draft.Gateway.MaxDeclaredPrefixesPerClient;
            EnableIpv6 = draft.Gateway.EnableIpv6;
            ClientToClient = draft.Gateway.ClientToClient;
        }
        finally
        {
            _bulkUpdating = false;
        }
        RaisePropertyChanged(nameof(CanEditSharedPassword));
    }

    private void OnServiceChanged(object? sender, EventArgs e) => ApplySnapshot(_service.Snapshot);

    private void ApplySnapshot(ServerWorkspaceSnapshot snapshot)
    {
        if (snapshot.State == ServerProcessState.Starting && _snapshot.State != ServerProcessState.Starting)
            _clearedThrough = 0;
        _snapshot = snapshot;
        ProcessState = snapshot.State;
        _processMessage = snapshot.Message;
        RaisePropertyChanged(nameof(ProcessMessage));
        RaisePropertyChanged(nameof(HasProcessMessage));
        if (snapshot.State == ServerProcessState.Failed && !string.IsNullOrWhiteSpace(snapshot.Message))
            SetFeedback(snapshot.Message, error: true);
        if (snapshot.Logs.Count > 0)
            _lastLogSequence = Math.Max(_lastLogSequence, snapshot.Logs[^1].Sequence);
        string log = string.Join(Environment.NewLine, snapshot.Logs.Where(entry => entry.Sequence > _clearedThrough).Select(entry => "[" + entry.Source + "] " + entry.Text));
        LogText = log;
        RaisePropertyChanged(nameof(HasLogs));
        RefreshCommands();
    }

    private void SetFeedback(string text, bool error)
    {
        _feedbackKey = null;
        FeedbackText = text;
        HasErrorFeedback = error && !string.IsNullOrEmpty(text);
        HasSuccessFeedback = !error && !string.IsNullOrEmpty(text);
    }

    private void SetLocalFeedback(string key, bool error)
    {
        _feedbackKey = key;
        FeedbackText = _loc[key];
        HasErrorFeedback = error && FeedbackText.Length > 0;
        HasSuccessFeedback = !error && FeedbackText.Length > 0;
    }

    private void MarkPeerDirty() => MarkDirty();

    private void OnTuningEditorChanged(object? sender, EventArgs e) => MarkDirty();

    private void MarkDirty()
    {
        if (_bulkUpdating)
            return;
        IsDirty = true;
        RaisePropertyChanged(nameof(SuggestedConfigFileName));
        RefreshCommands();
    }

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (!SetProperty(ref field, value, propertyName))
            return false;
        if (!_bulkUpdating)
        {
            IsDirty = true;
            if (propertyName == nameof(Name))
                RaisePropertyChanged(nameof(SuggestedConfigFileName));
        }
        return true;
    }

    private void SetBusy(bool value)
    {
        _busy = value;
        RaisePropertyChanged(nameof(IsBusy));
        RaisePropertyChanged(nameof(CanEditConfig));
        RefreshCommands();
    }

    private void SetPendingDiscard(Func<bool> action)
    {
        _pendingDiscard = action;
        RaisePropertyChanged(nameof(HasPendingDiscard));
        RaisePropertyChanged(nameof(PendingDiscardTitle));
        RaisePropertyChanged(nameof(PendingDiscardBody));
        RefreshCommands();
    }

    private void ClearPendingDiscard()
    {
        if (_pendingDiscard is null)
            return;
        _pendingDiscard = null;
        RaisePropertyChanged(nameof(HasPendingDiscard));
        RefreshCommands();
    }

    private void RefreshCommands()
    {
        RaisePropertyChanged(nameof(CanStart));
        RaisePropertyChanged(nameof(CanStop));
        NewCommand?.NotifyCanExecuteChanged();
        ValidateCommand?.NotifyCanExecuteChanged();
        ConfirmDiscardCommand?.NotifyCanExecuteChanged();
        CancelDiscardCommand?.NotifyCanExecuteChanged();
        AddPeerCommand?.NotifyCanExecuteChanged();
        StartCommand?.NotifyCanExecuteChanged();
        StopCommand?.NotifyCanExecuteChanged();
    }

    private void RaiseProcessProperties()
    {
        RaisePropertyChanged(nameof(ProcessStateText));
        RaisePropertyChanged(nameof(CanEditConfig));
        RaisePropertyChanged(nameof(IsRunning));
        RaisePropertyChanged(nameof(IsStopped));
        RefreshCommands();
    }

    private string SafeFileName(string value)
    {
        var chars = value.Trim().Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '-').ToArray();
        string cleaned = new string(chars).Trim('-');
        return cleaned.Length == 0 ? "server" : cleaned;
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => RefreshLocalization();

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _loc.LanguageChanged -= OnLanguageChanged;
        _service.Changed -= OnServiceChanged;
        TuningEditor.Changed -= OnTuningEditorChanged;
        TuningEditor.Dispose();
    }
}
