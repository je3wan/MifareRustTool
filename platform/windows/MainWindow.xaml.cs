using System.Collections.ObjectModel;
using System.Diagnostics;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Storage.Pickers;
using Windows.UI;

namespace YamtGui;

public sealed class LogEntry
{
    public string Text { get; set; } = string.Empty;
    public SolidColorBrush Brush { get; set; } = new SolidColorBrush(Colors.Gray);
}

public sealed partial class MainWindow : Window
{
    private const string WelcomeMessage =
        "\n\nMifareRustTool supports ACR122U and PN532 V2.0 NFC devices.\n" +
        "You can read, write, reset and format MIFARE S50 1K Gen1 UID Unlocked, Gen1 UID Locked, Gen1A, Gen1B and Gen2 CUID tags.\n";

    private const string ResetConfirmMessage =
        "Resetting the NFC tag will erase all stored data.\n" +
        "Do you wish to continue?";

    private const string FormatConfirmMessage =
        "Factory format the tag and erase everything.\nDo you wish to continue?";

    private const string FormatNoWipeConfirmMessage =
        "Rewrite the manufacturer block (UID) without wiping the rest of the tag.\nDo you wish to continue?";

    private const string FormatWrongLengthMessage =
        "Error: Wrong length of UID (4 byte) / Block 0 (16 byte)";

    private readonly YamtClient _client;
    private readonly ObservableCollection<LogEntry>[] _logs =
    {
        new ObservableCollection<LogEntry>(),
        new ObservableCollection<LogEntry>(),
        new ObservableCollection<LogEntry>(),
        new ObservableCollection<LogEntry>(),
        new ObservableCollection<LogEntry>(),
    };
    private readonly ListView[] _logViews;
    private readonly Control[] _busyDisabled;
    private readonly string _dumpsDirectory;

    private bool _busy;
    private int _callbackTab;
    private string _selectedDump = string.Empty;
    private bool _formatFiltering;

    public MainWindow()
    {
        InitializeComponent();
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1060, 800));

        _client = new YamtClient();
        var documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        var baseDir = Path.Combine(documents, "MifareRustTool");
        _dumpsDirectory = Path.Combine(baseDir, "dumps");
        _client.SetBaseDir(baseDir);

        _logViews = new[] { LogIdentify, LogRead, LogWrite, LogReset, LogFormat };
        for (var i = 0; i < _logViews.Length; i++)
        {
            _logViews[i].ItemsSource = _logs[i];
        }

        _busyDisabled = new Control[]
        {
            BtnIdentify, BtnRead, BtnOpenDumps, BtnWrite, BtnBrowse,
            BtnReset, BtnFormat, TxtFormat, ChkWipe,
        };

        DumpsLabel.Text = "Dumps are saved to " + _dumpsDirectory;
        VersionText.Text = "MifareRustTool v" + YamtClient.Version();

        _client.LogReceived += (level, message) =>
        {
            var tab = Volatile.Read(ref _callbackTab);
            DispatcherQueue.TryEnqueue(() => AppendLog(tab, level, message));
        };

        Closed += (_, _) => _client.Dispose();

        // Show the intro banner once the theme is resolved.
        RootGrid.Loaded += (_, _) =>
        {
            UpdateReader();
            AppendLog(0, YamtClient.LogDebug, WelcomeMessage);
        };
    }

    private SolidColorBrush MakeBrush(int level)
    {
        var dark = RootGrid.ActualTheme == ElementTheme.Dark;
        Color color = level switch
        {
            0 => dark ? Color.FromArgb(255, 158, 158, 158) : Color.FromArgb(255, 117, 117, 117),
            1 => dark ? Color.FromArgb(255, 100, 181, 246) : Color.FromArgb(255, 21, 101, 192),
            2 => dark ? Color.FromArgb(255, 129, 199, 132) : Color.FromArgb(255, 46, 125, 50),
            3 => dark ? Color.FromArgb(255, 255, 183, 77) : Color.FromArgb(255, 230, 81, 0),
            4 => dark ? Color.FromArgb(255, 239, 83, 80) : Color.FromArgb(255, 198, 40, 40),
            _ => dark ? Color.FromArgb(255, 255, 82, 82) : Color.FromArgb(255, 142, 0, 0),
        };
        return new SolidColorBrush(color);
    }

    private void AppendLog(int tab, int level, string message)
    {
        if (tab < 0 || tab >= _logs.Length)
        {
            return;
        }
        var entry = new LogEntry
        {
            Text = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} - {message}",
            Brush = MakeBrush(level),
        };
        _logs[tab].Add(entry);
        _logViews[tab].ScrollIntoView(entry);
    }

    private void UpdateReader()
    {
        var description = YamtClient.DescribeReader();
        ReaderText.Text = description;
        ToolTipService.SetToolTip(ReaderText, description);
        var detected = !description.StartsWith("No reader detected", StringComparison.OrdinalIgnoreCase);
        ReaderDot.Fill = new SolidColorBrush(detected
            ? Color.FromArgb(255, 46, 158, 79)
            : Color.FromArgb(255, 158, 158, 158));
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        foreach (var element in _busyDisabled)
        {
            element.IsEnabled = !busy;
        }
        BtnClearDump.IsEnabled = !busy && _selectedDump.Length > 0;
        BtnRescan.IsEnabled = !busy;
        BusyRing.IsActive = busy;
        BusyRing.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        if (busy)
        {
            StatusText.Text = "Working...";
        }
    }

    private void RunOperation(int tab, string label, Func<YamtClient, bool> work)
    {
        if (_busy)
        {
            return;
        }
        Volatile.Write(ref _callbackTab, tab);
        SetBusy(true);
        Task.Run(() =>
        {
            bool ok;
            try
            {
                ok = work(_client);
            }
            catch
            {
                ok = false;
            }
            var error = _client.LastError();
            DispatcherQueue.TryEnqueue(() => FinishOperation(tab, label, ok, error));
        });
    }

    private void FinishOperation(int tab, string label, bool ok, string error)
    {
        SetBusy(false);
        UpdateReader();
        if (ok)
        {
            StatusText.Text = $"{label} complete.";
        }
        else
        {
            StatusText.Text = $"{label} failed - see log.";
            if (!string.IsNullOrWhiteSpace(error))
            {
                AppendLog(tab, YamtClient.LogError, error);
            }
        }
    }

    private void OnIdentifyClick(object sender, RoutedEventArgs e)
    {
        RunOperation(0, "Identify", client => client.Identify());
    }

    private void OnReadClick(object sender, RoutedEventArgs e)
    {
        RunOperation(1, "Read", client =>
        {
            var ok = client.Read(out var path);
            if (ok)
            {
                DispatcherQueue.TryEnqueue(() =>
                {
                    LastSavedLabel.Text = "Last saved: " + path;
                    LastSavedLabel.Visibility = Visibility.Visible;
                    ToolTipService.SetToolTip(LastSavedLabel, path);
                });
            }
            return ok;
        });
    }

    private async void OnBrowseClick(object sender, RoutedEventArgs e)
    {
        var picker = new FileOpenPicker();
        picker.FileTypeFilter.Add(".dump");
        picker.FileTypeFilter.Add("*");
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);

        var file = await picker.PickSingleFileAsync();
        if (file == null)
        {
            return;
        }
        var path = file.Path;
        if (YamtClient.ValidateDump(path, out var summary))
        {
            _selectedDump = path;
            TxtDumpPath.Text = path;
            ToolTipService.SetToolTip(TxtDumpPath, path);
            BtnClearDump.IsEnabled = true;
            WriteSummary.Text = "Valid dump: " + summary;
            AppendLog(2, YamtClient.LogInfo, "Valid dump loaded: " + path);
        }
        else
        {
            _selectedDump = string.Empty;
            TxtDumpPath.Text = string.Empty;
            BtnClearDump.IsEnabled = false;
            WriteSummary.Text = "No valid dump selected.";
            AppendLog(2, YamtClient.LogError,
                "Failed to load dump. The file may be corrupted.");
        }
    }

    private void OnClearDumpClick(object sender, RoutedEventArgs e)
    {
        _selectedDump = string.Empty;
        TxtDumpPath.Text = string.Empty;
        BtnClearDump.IsEnabled = false;
        WriteSummary.Text = "No dump selected.";
    }

    private void OnWriteClick(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }
        if (_selectedDump.Length == 0)
        {
            AppendLog(2, YamtClient.LogError, "No dump selected.");
            StatusText.Text = "No dump selected.";
            return;
        }
        var path = _selectedDump;
        RunOperation(2, "Write", client => client.WriteDump(path));
    }

    private void OnOpenDumpsClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(_dumpsDirectory);
            Process.Start(new ProcessStartInfo(_dumpsDirectory) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            AppendLog(1, YamtClient.LogError,
                $"Error: Unable to create dumps directory {_dumpsDirectory}: {ex.Message}");
        }
    }

    private async void OnResetClick(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }
        var dialog = new ContentDialog
        {
            XamlRoot = RootGrid.XamlRoot,
            Title = "Confirm Reset",
            Content = ResetConfirmMessage,
            PrimaryButtonText = "Yes",
            CloseButtonText = "No",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            RunOperation(3, "Reset", client => client.Reset());
        }
    }

    private void OnFormatTextChanged(object sender, TextChangedEventArgs e)
    {
        if (_formatFiltering)
        {
            return;
        }
        var input = TxtFormat.Text;
        var filtered = new string(input.Where(Uri.IsHexDigit).Take(32).ToArray());
        if (filtered != input)
        {
            _formatFiltering = true;
            TxtFormat.Text = filtered;
            TxtFormat.SelectionStart = filtered.Length;
            _formatFiltering = false;
        }
    }

    private async void OnFormatClick(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            return;
        }
        var input = TxtFormat.Text.Trim();
        var wipe = ChkWipe.IsChecked == true;
        if (input.Length != 0 && input.Length != 8 && input.Length != 32)
        {
            AppendLog(4, YamtClient.LogError, FormatWrongLengthMessage);
            StatusText.Text = "Format failed - see log.";
            return;
        }
        var dialog = new ContentDialog
        {
            XamlRoot = RootGrid.XamlRoot,
            Title = wipe ? "Confirm Factory Format" : "Confirm UID Update",
            Content = wipe ? FormatConfirmMessage : FormatNoWipeConfirmMessage,
            PrimaryButtonText = "Yes",
            CloseButtonText = "No",
            DefaultButton = ContentDialogButton.Close,
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary)
        {
            RunOperation(4, "Format", client => client.Format(input, wipe));
        }
    }

    private void OnClearLogClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button button && button.Tag is string tag && int.TryParse(tag, out var tab)
            && tab >= 0 && tab < _logs.Length)
        {
            _logs[tab].Clear();
        }
    }

    private void OnRescanClick(object sender, RoutedEventArgs e)
    {
        UpdateReader();
    }

    private void OnExitClick(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private async void OnAboutClick(object sender, RoutedEventArgs e)
    {
        var dialog = new ContentDialog
        {
            XamlRoot = RootGrid.XamlRoot,
            Title = "About MifareRustTool",
            Content = "MifareRustTool\nVersion " + YamtClient.Version() + "\n\n" +
                      "Native WinUI 3 front-end for MIFARE Classic S50 1K tags on ACR122U (USB) " +
                      "and PN532 V2.0 (UART) readers.\n\n" +
                      "Supports Gen1 UID Locked, Gen1A UID Changeable, Gen1B UID Changeable and " +
                      "Gen2 CUID tags.\n\n" +
                      "Author: Jeewan\n" +
                      "Based on Yet Another Mifare Tool (YAMT) by skylandersNFC.\n" +
                      "Developed with the assistance of AI.",
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Close,
        };
        await dialog.ShowAsync();
    }
}
