using Avalonia;
using Avalonia.Controls;
using TsubasaSharp.Desktop.Core.ViewModels;

namespace TsubasaSharp.Desktop;

public partial class MainWindow : Window
{
    private bool _initialized;

    public MainWindow()
    {
        InitializeComponent();
        Opened += OnOpened;
        SizeChanged += OnSizeChanged;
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
            await viewModel.InitializeAsync();
        }
    }

    private void OnSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        if (DataContext is MainWindowViewModel viewModel)
        {
            viewModel.UpdateWindowWidth(e.NewSize.Width);
        }
    }
}
