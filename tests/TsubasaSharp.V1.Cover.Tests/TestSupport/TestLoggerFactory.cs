using Microsoft.Extensions.Logging;

namespace TsubasaSharp.V1.Cover.Tests;

internal sealed class TestLoggerFactory : ILoggerFactory
{
    private readonly List<(LogLevel Level, string Category, string Message)> _entries = [];

    public IReadOnlyList<(LogLevel Level, string Category, string Message)> Entries
    {
        get { lock (_entries) return _entries.ToArray(); }
    }

    public void AddProvider(ILoggerProvider provider)
    {
    }

    public ILogger CreateLogger(string categoryName) => new Collector(this, categoryName);

    public void Dispose()
    {
    }

    private void Record(LogLevel level, string category, string message)
    {
        lock (_entries) _entries.Add((level, category, message));
    }

    private sealed class Collector(TestLoggerFactory factory, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var message = formatter(state, exception);
            if (exception is not null) message += " :: " + exception.GetType().Name + ": " + exception.Message + (exception.InnerException is null ? string.Empty : " --> " + exception.InnerException.Message);
            factory.Record(logLevel, category, message);
        }
    }
}
