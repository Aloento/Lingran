using Avalonia;
using Avalonia.Controls;
using Avalonia.Threading;
using TsubasaSharp.Desktop.Core.ViewModels;

namespace TsubasaSharp.Desktop;

public partial class MainWindow : Window
{
    private bool _initialized;
    private readonly DispatcherTimer _runtimeTimer;

    public MainWindow()
    {
        InitializeComponent();
        Opened += OnOpened;
        SizeChanged += OnSizeChanged;
        Closed += OnClosed;
        _runtimeTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _runtimeTimer.Tick += OnRuntimeTimerTick;
    }

    private async void OnOpened(object? sender, EventArgs e)
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;
        if (DataContext is MainWindowViewModel viewModel)
        {
            viewModel.UpdateWindowWidth(ClientSize.Width);
            _runtimeTimer.Start();
            await viewModel.InitializeAsync();
        }
    }

    private void OnRuntimeTimerTick(object? sender, EventArgs e)
    {
        if (DataContext is MainWindowViewModel viewModel)
        {
            viewModel.Runtime.Tick();
        }
    }

    private void OnClosed(object? sender, EventArgs e)
    {
        _runtimeTimer.Stop();
        _runtimeTimer.Tick -= OnRuntimeTimerTick;
    }

    private void OnSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        if (DataContext is MainWindowViewModel viewModel)
        {
            viewModel.UpdateWindowWidth(e.NewSize.Width);
        }
    }
}
