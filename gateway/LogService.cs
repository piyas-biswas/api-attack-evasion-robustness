using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Channels;

namespace Gateway;

public record LogEntry(string Method, string Path, string Excerpt, string Variant,
                       double Score, int Blocked, string StatusText, double ModelMs, double TotalMs);

public class LogService : BackgroundService
{
    private const string Header = "ts,method,path,excerpt,variant,score,blocked,status,model_ms,total_ms";

    private static readonly Regex Sensitive =
        new(@"(?i)\b(password\w*|pwd|ntc|dni|email|login)=([^&]*)", RegexOptions.Compiled);

    private readonly Channel<LogEntry> _queue = Channel.CreateBounded<LogEntry>(
        new BoundedChannelOptions(20000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly string _file;
    private readonly ILogger<LogService> _log;

    public LogService(IConfiguration cfg, IHostEnvironment env, ILogger<LogService> log)
    {
        _log = log;
        var configured = cfg["DecisionLog:CsvPath"] ?? "../results/decisions.csv";
        _file = Path.GetFullPath(Path.Combine(env.ContentRootPath, configured));
    }

    public void Enqueue(LogEntry e) => _queue.Writer.TryWrite(e);

    public static string Excerpt(string query, string body)
    {
        var s = (query + " " + body).Trim();
        s = Sensitive.Replace(s, m => m.Groups[1].Value + "=***");
        return s.Length > 300 ? s[..300] : s;
    }

    private static string Q(string s)
    {
        s = s.Replace("\r", " ").Replace("\n", " ").Replace("\"", "\"\"");
        return "\"" + s + "\"";
    }

    private static string N(double v, string fmt) => v.ToString(fmt, CultureInfo.InvariantCulture);

    private async Task<StreamWriter> OpenAsync(CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                var fs = new FileStream(_file, FileMode.Append, FileAccess.Write,
                                        FileShare.ReadWrite | FileShare.Delete);
                var w = new StreamWriter(fs, new UTF8Encoding(false)) { AutoFlush = true };
                if (fs.Length == 0) await w.WriteLineAsync(Header);
                return w;
            }
            catch (IOException ex) when (attempt < 10)
            {
                _log.LogWarning("Log file is locked by another program (attempt {N}/10): {Msg}", attempt, ex.Message);
                await Task.Delay(1000, ct);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        _log.LogInformation("Decision log file: {File}", _file);
        Directory.CreateDirectory(Path.GetDirectoryName(_file)!);

        StreamWriter? writer = null;
        try
        {
            writer = await OpenAsync(ct);
            await foreach (var e in _queue.Reader.ReadAllAsync(ct))
            {
                try
                {
                    var line = string.Join(",",
                        DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                        Q(e.Method),
                        Q(e.Path.Length > 500 ? e.Path[..500] : e.Path),
                        Q(e.Excerpt), Q(e.Variant),
                        N(e.Score, "F4"), e.Blocked, Q(e.StatusText),
                        N(e.ModelMs, "F2"), N(e.TotalMs, "F2"));
                    await writer.WriteLineAsync(line);
                }
                catch (IOException ex)
                {
                    _log.LogWarning(ex, "Could not write one decision row");
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (IOException ex)
        {
            _log.LogError(ex, "Decision log disabled: could not open {File}. Close any program that has it open.", _file);
        }
        finally
        {
            writer?.Dispose();
        }
    }
}