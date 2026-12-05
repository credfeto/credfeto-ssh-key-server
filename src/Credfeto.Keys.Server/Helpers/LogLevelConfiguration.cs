using System;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Serilog;
using Serilog.Events;

namespace Credfeto.Keys.Server.Helpers;

public static class LogLevelConfiguration
{
    private const string LOG_LEVEL_SECTION = "Logging:LogLevel";
    private const string DEFAULT_CATEGORY = "Default";

    // Serilog has no "None": a minimum above Fatal writes nothing.
    private const LogEventLevel NOTHING = (LogEventLevel)((int)LogEventLevel.Fatal + 1);

    public static LoggerConfiguration ApplyLogLevels(this LoggerConfiguration configuration, IConfiguration settings)
    {
        LoggerConfiguration result = configuration.MinimumLevel.Is(LogEventLevel.Information);

        foreach (IConfigurationSection section in settings.GetSection(LOG_LEVEL_SECTION).GetChildren())
        {
            if (!TryParse(value: section.Value, out LogEventLevel level))
            {
                continue;
            }

            result = string.Equals(
                a: section.Key,
                b: DEFAULT_CATEGORY,
                comparisonType: StringComparison.OrdinalIgnoreCase
            )
                ? result.MinimumLevel.Is(level)
                : result.MinimumLevel.Override(source: section.Key, minimumLevel: level);
        }

        return result;
    }

    public static bool TryParse(string? value, out LogEventLevel level)
    {
        if (
            string.IsNullOrWhiteSpace(value)
            || !Enum.TryParse(value: value.Trim(), ignoreCase: true, out LogLevel logLevel)
            || !Enum.IsDefined(logLevel)
        )
        {
            level = LogEventLevel.Information;

            return false;
        }

        level = ToSerilog(logLevel);

        return true;
    }

    private static LogEventLevel ToSerilog(LogLevel logLevel)
    {
        return logLevel switch
        {
            LogLevel.Trace => LogEventLevel.Verbose,
            LogLevel.Debug => LogEventLevel.Debug,
            LogLevel.Information => LogEventLevel.Information,
            LogLevel.Warning => LogEventLevel.Warning,
            LogLevel.Error => LogEventLevel.Error,
            LogLevel.Critical => LogEventLevel.Fatal,
            _ => NOTHING,
        };
    }
}
