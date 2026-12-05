using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Credfeto.Keys.Server.Helpers;
using FunFair.Test.Common;
using Microsoft.Extensions.Configuration;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Xunit;

namespace Credfeto.Keys.Server.Tests;

public sealed class LogLevelConfigurationTests : TestBase
{
    private const string ASP_NET_CORE_CATEGORY = "Microsoft.AspNetCore.Hosting.Diagnostics";
    private const string APP_CATEGORY = "Credfeto.Keys.Server.Helpers.Endpoints";

    [Fact]
    public async Task ShippedSettingsDropAspNetCoreInformationAndKeepAppInformationAsync()
    {
        IReadOnlyList<LogEvent> written = await WriteAsync(
            ShippedSettings(),
            category: ASP_NET_CORE_CATEGORY,
            level: LogEventLevel.Information
        );
        Assert.Empty(written);

        written = await WriteAsync(ShippedSettings(), category: APP_CATEGORY, level: LogEventLevel.Information);
        Assert.Single(written);
    }

    [Fact]
    public async Task ShippedSettingsDropDebugAsync()
    {
        IReadOnlyList<LogEvent> written = await WriteAsync(
            ShippedSettings(),
            category: APP_CATEGORY,
            level: LogEventLevel.Debug
        );

        Assert.Empty(written);
    }

    [Fact]
    public async Task ShippedSettingsKeepAspNetCoreWarningsAsync()
    {
        IReadOnlyList<LogEvent> written = await WriteAsync(
            ShippedSettings(),
            category: ASP_NET_CORE_CATEGORY,
            level: LogEventLevel.Warning
        );

        Assert.Single(written);
    }

    [Fact]
    public async Task CategoryOverrideFromEnvironmentBringsAspNetCoreInformationBackAsync()
    {
        IConfiguration settings = WithOverrides(("Logging:LogLevel:Microsoft.AspNetCore", "Information"));

        IReadOnlyList<LogEvent> written = await WriteAsync(
            settings,
            category: ASP_NET_CORE_CATEGORY,
            level: LogEventLevel.Information
        );

        Assert.Single(written);
    }

    [Fact]
    public async Task DefaultDebugBringsAppDebugBackButLeavesAspNetCoreAtWarningAsync()
    {
        IConfiguration settings = WithOverrides(("Logging:LogLevel:Default", "Debug"));

        Assert.Single(await WriteAsync(settings, category: APP_CATEGORY, level: LogEventLevel.Debug));
        Assert.Empty(await WriteAsync(settings, category: ASP_NET_CORE_CATEGORY, level: LogEventLevel.Information));
    }

    [Fact]
    public async Task CategoryOverrideBelowDefaultIsWrittenAsync()
    {
        IConfiguration settings = WithOverrides(("Logging:LogLevel:Microsoft.AspNetCore", "Trace"));

        Assert.Single(await WriteAsync(settings, category: ASP_NET_CORE_CATEGORY, level: LogEventLevel.Verbose));
    }

    [Fact]
    public async Task NoneWritesNothingForTheCategoryAsync()
    {
        IConfiguration settings = WithOverrides(("Logging:LogLevel:Microsoft.AspNetCore", "None"));

        Assert.Empty(await WriteAsync(settings, category: ASP_NET_CORE_CATEGORY, level: LogEventLevel.Fatal));
    }

    [Fact]
    public async Task NoLoggingSectionDefaultsToInformationAsync()
    {
        IConfiguration settings = new ConfigurationBuilder().Build();

        Assert.Single(await WriteAsync(settings, category: ASP_NET_CORE_CATEGORY, level: LogEventLevel.Information));
        Assert.Empty(await WriteAsync(settings, category: APP_CATEGORY, level: LogEventLevel.Debug));
    }

    [Theory]
    [InlineData("Trace", LogEventLevel.Verbose)]
    [InlineData("debug", LogEventLevel.Debug)]
    [InlineData("Information", LogEventLevel.Information)]
    [InlineData(" Warning ", LogEventLevel.Warning)]
    [InlineData("Error", LogEventLevel.Error)]
    [InlineData("Critical", LogEventLevel.Fatal)]
    public static void TryParseMapsLogLevelNames(string value, LogEventLevel expected)
    {
        bool parsed = LogLevelConfiguration.TryParse(value: value, out LogEventLevel level);

        Assert.True(parsed, userMessage: "Should parse");
        Assert.Equal(expected: expected, actual: level);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Loud")]
    [InlineData("42")]
    public static void TryParseRejectsUnknownValues(string? value)
    {
        bool parsed = LogLevelConfiguration.TryParse(value: value, out LogEventLevel level);

        Assert.False(parsed, userMessage: "Should not parse");
        Assert.Equal(expected: LogEventLevel.Information, actual: level);
    }

    [Fact]
    public async Task InvalidValueIsIgnoredAsync()
    {
        IConfiguration settings = WithOverrides(("Logging:LogLevel:Microsoft.AspNetCore", "Loud"));

        Assert.Single(await WriteAsync(settings, category: ASP_NET_CORE_CATEGORY, level: LogEventLevel.Information));
    }

    private static IConfiguration ShippedSettings()
    {
        string path = Path.Combine(path1: AppContext.BaseDirectory, path2: "appsettings.json");
        Assert.True(File.Exists(path), userMessage: "The shipped appsettings.json should be next to the tests");

        return new ConfigurationBuilder().AddJsonFile(path: path, optional: false, reloadOnChange: false).Build();
    }

    private static IConfiguration WithOverrides(params (string Key, string Value)[] overrides)
    {
        string path = Path.Combine(path1: AppContext.BaseDirectory, path2: "appsettings.json");

        return new ConfigurationBuilder()
            .AddJsonFile(path: path, optional: false, reloadOnChange: false)
            .AddInMemoryCollection(
                overrides.Select(static o => new KeyValuePair<string, string?>(key: o.Key, value: o.Value))
            )
            .Build();
    }

    private static async ValueTask<IReadOnlyList<LogEvent>> WriteAsync(
        IConfiguration settings,
        string category,
        LogEventLevel level
    )
    {
        CollectingSink sink = new();

        await using (
            Logger logger = new LoggerConfiguration().ApplyLogLevels(settings).WriteTo.Sink(sink).CreateLogger()
        )
        {
            logger
                .ForContext(propertyName: Constants.SourceContextPropertyName, value: category)
                .Write(level: level, messageTemplate: "Test message");
        }

        return sink.Events;
    }

    private sealed class CollectingSink : ILogEventSink
    {
        private readonly List<LogEvent> _events = [];

        public IReadOnlyList<LogEvent> Events => this._events;

        public void Emit(LogEvent logEvent)
        {
            this._events.Add(logEvent);
        }
    }
}
