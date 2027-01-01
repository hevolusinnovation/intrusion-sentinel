using IntrusionSentinel.Core.Cloud;
using IntrusionSentinel.Server.Authentication;
using IntrusionSentinel.Server.Tools;

namespace IntrusionSentinel.Server.Cloud;

/// <summary>The <c>azure</c> mode: the watch, its one tool and its one route. Nothing here acts, proposes or bans.</summary>
public static class CloudRegistration
{
    public static void AddCloudWatch(this IServiceCollection services, AzureOptions options)
    {
        services.AddSingleton(options);
        services.AddSingleton<ILogAnalytics>(_ => new LogAnalyticsClient(LogAnalyticsClient.CreateHttp(), LogAnalyticsClient.CreateCredential(options), options));
        // The client of the code-hosting service, only when a person turned the release-scan check on (specification 018):
        // with nothing configured there is no client, and nobody outside Azure is called.
        if (options.Policy.ReleaseScan is { } scan)
            services.AddSingleton<IReleaseRuns>(sp => new ReleaseRunsClient(scan, options.ReleaseScan.TokenFile ?? "", sp.GetRequiredService<TimeProvider>(),
                ReleaseRunsClient.CreateTransport(), sp.GetService<Perimeter.PerimeterOptions>()));
        services.AddSingleton<CloudWatch>();
        services.AddHostedService(sp => sp.GetRequiredService<CloudWatch>());
        services.AddScoped<CloudTools>();
    }

    public static void MapCloudApi(this WebApplication app) =>
        app.MapGet("/api/cloud", (CloudWatch watch, int? hours) => Results.Ok(watch.Report(hours ?? CloudReport.DefaultHours)))
            .RequireAuthorization(KeyPolicies.Query);
}
