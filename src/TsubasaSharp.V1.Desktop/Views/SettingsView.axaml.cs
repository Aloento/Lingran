using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using TsubasaSharp.V1.Desktop.Core.ViewModels;

namespace TsubasaSharp.V1.Desktop.Views;

public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        InitializeComponent();
    }

    private async void OnOpenFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not SettingsPageViewModel viewModel)
        {
            return;
        }

        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null)
        {
            viewModel.ReportFilePickerUnavailable();
            return;
        }

        try
        {
            var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = viewModel.FileDialogTitle,
                AllowMultiple = false,
                FileTypeFilter = new[]
                {
                    new FilePickerFileType(viewModel.FileFilterName)
                    {
                        Patterns = new[] { "*.json" },
                        MimeTypes = new[] { "application/json" },
                    },
                },
            });

            if (files.Count == 0)
            {
                return;
            }

            string? path = files[0].TryGetLocalPath();
            if (string.IsNullOrWhiteSpace(path))
            {
                viewModel.ReportFilePickerUnavailable();
                return;
            }

            await viewModel.LoadFromFileAsync(path);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            viewModel.ReportFilePickerUnavailable();
        }
    }
}
