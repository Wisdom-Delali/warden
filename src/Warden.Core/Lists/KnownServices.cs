namespace Warden.Core.Lists;

/// <summary>
/// Windows services whose documented purpose includes collecting or transmitting usage, diagnostic or
/// location data. This list is informational: it says what a service is <em>for</em>. Whether it is
/// actually talking to the network right now comes from live connection data.
/// </summary>
public static class KnownServices
{
    public sealed record ServiceNote(string Category, string Description);

    private static readonly Dictionary<string, ServiceNote> Notes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["DiagTrack"] = new("Telemetry", "Connected User Experiences and Telemetry: the main Windows telemetry uploader."),
        ["dmwappushservice"] = new("Telemetry", "Device Management WAP Push: routes telemetry/management messages."),
        ["dmwappushsvc"] = new("Telemetry", "Device Management WAP Push (legacy name)."),
        ["WerSvc"] = new("Diagnostics", "Windows Error Reporting: uploads crash reports and memory dumps to Microsoft."),
        ["wercplsupport"] = new("Diagnostics", "Problem Reports control panel support."),
        ["DPS"] = new("Diagnostics", "Diagnostic Policy Service: problem detection and troubleshooting."),
        ["WdiServiceHost"] = new("Diagnostics", "Diagnostic Service Host."),
        ["WdiSystemHost"] = new("Diagnostics", "Diagnostic System Host."),
        ["diagsvc"] = new("Diagnostics", "Diagnostic Execution Service: runs Microsoft-initiated diagnostics."),
        ["InventorySvc"] = new("Telemetry", "Inventory and Compatibility Appraisal: inventories installed apps and hardware."),
        ["PcaSvc"] = new("Diagnostics", "Program Compatibility Assistant: monitors programs you run."),
        ["lfsvc"] = new("Location", "Geolocation Service: provides your location to apps."),
        ["MapsBroker"] = new("Location", "Downloaded Maps Manager: fetches map data."),
        ["CDPSvc"] = new("Sync", "Connected Devices Platform: cross-device experiences (phone link, timeline)."),
        ["CDPUserSvc"] = new("Sync", "Connected Devices Platform user service."),
        ["OneSyncSvc"] = new("Sync", "Sync Host: syncs mail, contacts, calendar and other user data."),
        ["wisvc"] = new("Telemetry", "Windows Insider Service: insider builds send extra diagnostics."),
        ["RetailDemo"] = new("Telemetry", "Retail Demo Service."),
        ["WaaSMedicSvc"] = new("Update", "Windows Update Medic: repairs and re-enables update components."),
        ["UsoSvc"] = new("Update", "Update Orchestrator: schedules update scans and downloads."),
        ["wuauserv"] = new("Update", "Windows Update."),
        ["DoSvc"] = new("Update", "Delivery Optimization: peer-to-peer update distribution; can upload to other PCs."),
        ["BITS"] = new("Update", "Background Intelligent Transfer: background downloads for many apps."),
        ["SgrmBroker"] = new("Security", "System Guard Runtime Monitor."),
        ["WSearch"] = new("Indexing", "Windows Search indexer (local; cloud search content when enabled)."),
        ["NvTelemetryContainer"] = new("Telemetry", "NVIDIA telemetry container."),
        ["edgeupdate"] = new("Update", "Microsoft Edge updater."),
        ["gupdate"] = new("Update", "Google updater."),
        ["AdobeARMservice"] = new("Update", "Adobe updater."),
    };

    public static ServiceNote? Lookup(string serviceName)
    {
        if (Notes.TryGetValue(serviceName, out var note)) return note;
        // Per-user services carry a random suffix: CDPUserSvc_3f2a1 → CDPUserSvc
        var underscore = serviceName.LastIndexOf('_');
        return underscore > 0 && Notes.TryGetValue(serviceName[..underscore], out note) ? note : null;
    }

    public static bool IsDataCollector(string serviceName) =>
        Lookup(serviceName) is { Category: "Telemetry" or "Diagnostics" or "Location" or "Sync" };
}
