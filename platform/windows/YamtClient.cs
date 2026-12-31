using System.Runtime.InteropServices;
using System.Text;

namespace YamtGui;

/// <summary>
/// P/Invoke wrapper around yamt.dll (the Rust core's C ABI, include/yamt_core.h).
/// Every operation auto-detects the connected reader.
/// </summary>
public sealed class YamtClient : IDisposable
{
    public const int LogTrace = 0;
    public const int LogDebug = 1;
    public const int LogInfo = 2;
    public const int LogWarning = 3;
    public const int LogError = 4;
    public const int LogCritical = 5;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void LogCallback(int level, IntPtr message, IntPtr userdata);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr yamt_version();

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr yamt_core_new();

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern void yamt_core_free(IntPtr core);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern void yamt_core_set_log_callback(IntPtr core, LogCallback? callback, IntPtr userdata);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern void yamt_core_set_base_dir(
        IntPtr core, [MarshalAs(UnmanagedType.LPUTF8Str)] string? dir);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr yamt_core_last_error(IntPtr core);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr yamt_reader_describe();

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern void yamt_string_free(IntPtr text);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yamt_identify(IntPtr core);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yamt_read(IntPtr core, byte[] outPath, UIntPtr outPathLen);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yamt_write(
        IntPtr core, [MarshalAs(UnmanagedType.LPUTF8Str)] string dumpPath);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yamt_reset(IntPtr core);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yamt_format(
        IntPtr core, [MarshalAs(UnmanagedType.LPUTF8Str)] string? inputHex, int factoryFormat);

    [DllImport("yamt", CallingConvention = CallingConvention.Cdecl)]
    private static extern int yamt_validate_dump(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string dumpPath, byte[] outSummary, UIntPtr outSummaryLen);

    private IntPtr _core;
    // Kept as a field so the GC never collects the delegate while native code holds it.
    private readonly LogCallback _callback;

    /// <summary>Raised on the worker thread that is running an operation.</summary>
    public event Action<int, string>? LogReceived;

    public YamtClient()
    {
        _core = yamt_core_new();
        _callback = HandleLog;
        yamt_core_set_log_callback(_core, _callback, IntPtr.Zero);
    }

    ~YamtClient()
    {
        Dispose(false);
    }

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    private void Dispose(bool disposing)
    {
        if (_core != IntPtr.Zero)
        {
            yamt_core_set_log_callback(_core, null, IntPtr.Zero);
            yamt_core_free(_core);
            _core = IntPtr.Zero;
        }
        if (disposing)
        {
            LogReceived = null;
        }
    }

    private void HandleLog(int level, IntPtr message, IntPtr userdata)
    {
        var text = Marshal.PtrToStringUTF8(message) ?? string.Empty;
        LogReceived?.Invoke(level, text);
    }

    public void SetBaseDir(string dir)
    {
        yamt_core_set_base_dir(_core, string.IsNullOrWhiteSpace(dir) ? null : dir);
    }

    public string LastError()
    {
        var ptr = yamt_core_last_error(_core);
        return ptr == IntPtr.Zero ? string.Empty : (Marshal.PtrToStringUTF8(ptr) ?? string.Empty);
    }

    public bool Identify() => yamt_identify(_core) == 0;

    public bool Read(out string savedPath)
    {
        var buffer = new byte[4096];
        var ok = yamt_read(_core, buffer, (UIntPtr)buffer.Length) == 0;
        var length = Array.IndexOf(buffer, (byte)0);
        if (length < 0)
        {
            length = buffer.Length;
        }
        savedPath = Encoding.UTF8.GetString(buffer, 0, length);
        return ok;
    }

    public bool WriteDump(string dumpPath) => yamt_write(_core, dumpPath) == 0;

    public bool Reset() => yamt_reset(_core) == 0;

    public bool Format(string inputHex, bool factoryFormat)
    {
        var trimmed = inputHex.Trim();
        return yamt_format(_core, trimmed.Length == 0 ? null : trimmed, factoryFormat ? 1 : 0) == 0;
    }

    public static string DescribeReader()
    {
        var ptr = yamt_reader_describe();
        if (ptr == IntPtr.Zero)
        {
            return "No reader detected";
        }
        try
        {
            var text = Marshal.PtrToStringUTF8(ptr);
            return string.IsNullOrEmpty(text) ? "No reader detected" : text;
        }
        finally
        {
            yamt_string_free(ptr);
        }
    }

    public static bool ValidateDump(string path, out string summary)
    {
        var buffer = new byte[512];
        var ok = yamt_validate_dump(path, buffer, (UIntPtr)buffer.Length) == 0;
        var length = Array.IndexOf(buffer, (byte)0);
        if (length < 0)
        {
            length = buffer.Length;
        }
        summary = Encoding.UTF8.GetString(buffer, 0, length);
        return ok;
    }

    public static string Version()
    {
        var ptr = yamt_version();
        return ptr == IntPtr.Zero ? "1.4.0" : (Marshal.PtrToStringUTF8(ptr) ?? "1.4.0");
    }
}
