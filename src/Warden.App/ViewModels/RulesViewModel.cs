using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Warden.App.Services;
using Warden.Core.Firewall;
using Warden.Core.Models;

namespace Warden.App.ViewModels;

public sealed partial class RulesViewModel : ObservableObject
{
    private readonly IFirewallManager _firewall;
    private readonly IDialogs _dialogs;

    public RulesViewModel(IFirewallManager firewall, IDialogs dialogs)
    {
        _firewall = firewall;
        _dialogs = dialogs;
    }

    public ObservableCollection<FirewallRuleInfo> Items { get; } = new();

    public RuleDirection[] Directions { get; } = Enum.GetValues<RuleDirection>();
    public RuleAction[] Actions { get; } = Enum.GetValues<RuleAction>();
    public RuleProtocol[] Protocols { get; } = Enum.GetValues<RuleProtocol>();

    [ObservableProperty] private FirewallRuleInfo? _selected;
    [ObservableProperty] private string _message = "";
    [ObservableProperty] private bool _busy;

    // New-rule form
    [ObservableProperty] private string _name = "";
    [ObservableProperty] private RuleDirection _direction = RuleDirection.Outbound;
    [ObservableProperty] private RuleAction _action = RuleAction.Block;
    [ObservableProperty] private RuleProtocol _protocol = RuleProtocol.Any;
    [ObservableProperty] private string _programPath = "";
    [ObservableProperty] private string _serviceName = "";
    [ObservableProperty] private string _remoteAddresses = "";
    [ObservableProperty] private string _remotePorts = "";
    [ObservableProperty] private string _localPorts = "";

    public void Prefill(ConnectionSnapshot c)
    {
        Name = $"Custom rule for {c.Process.Name}";
        Direction = RuleDirection.Outbound;
        Action = RuleAction.Block;
        ProgramPath = c.Process.Path ?? "";
        ServiceName = c.Process.Services.Count == 1 ? c.Process.Services[0].Name : "";
        RemoteAddresses = c.RemoteAddress?.ToString() ?? "";
        Protocol = c.Protocol == NetProtocol.Tcp ? RuleProtocol.Tcp : RuleProtocol.Udp;
        RemotePorts = c.RemoteAddress is null ? "" : c.RemotePort.ToString(System.Globalization.CultureInfo.InvariantCulture);
        LocalPorts = "";
        Message = "Pre-filled from the selected connection. Remove the fields you don't want to restrict on.";
    }

    [RelayCommand]
    private void ClearForm()
    {
        Name = ProgramPath = ServiceName = RemoteAddresses = RemotePorts = LocalPorts = Message = "";
        Direction = RuleDirection.Outbound;
        Action = RuleAction.Block;
        Protocol = RuleProtocol.Any;
    }

    [RelayCommand]
    private void Browse()
    {
        if (_dialogs.PickExecutable() is { } path) ProgramPath = path;
    }

    [RelayCommand]
    private async Task Refresh()
    {
        Busy = true;
        try
        {
            var rules = await Task.Run(_firewall.ListRules);
            Items.Clear();
            foreach (var r in rules) Items.Add(r);
        }
        catch (Exception ex)
        {
            Message = $"Could not read firewall rules: {ex.Message}";
        }
        finally
        {
            Busy = false;
        }
    }

    [RelayCommand]
    private async Task Create()
    {
        var spec = new FirewallRuleSpec
        {
            DisplayName = Name.Trim(),
            Direction = Direction,
            Action = Action,
            Protocol = Protocol,
            ProgramPath = Blank(ProgramPath),
            ServiceName = Blank(ServiceName),
            RemoteAddresses = Blank(RemoteAddresses),
            RemotePorts = Blank(RemotePorts),
            LocalPorts = Blank(LocalPorts),
            Description = "Custom rule created in Warden",
        };

        var errors = spec.Validate();
        if (errors.Count > 0)
        {
            Message = string.Join(Environment.NewLine, errors);
            return;
        }
        if (spec.ProgramPath is { } p && FirewallSafety.CheckProgramBlock(Path.GetFileName(p), p) is { } why && spec.Action == RuleAction.Block && spec.ServiceName is null)
        {
            if (!_dialogs.Confirm("Risky rule", why + "\n\nCreate the rule anyway?")) return;
        }
        if (spec.Action == RuleAction.Allow && spec.Direction == RuleDirection.Inbound &&
            !_dialogs.Confirm("Inbound allow rule", "Inbound ALLOW rules open your PC to incoming connections. Continue?"))
            return;

        try
        {
            var name = await Task.Run(() => _firewall.AddRule(spec));
            Message = $"Created {name}";
            await Refresh();
        }
        catch (Exception ex)
        {
            Message = $"Failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task Delete()
    {
        if (Selected is not { } r) return;
        if (!_dialogs.Confirm("Delete rule", $"Delete firewall rule:\n\n{r.Name}?")) return;
        try
        {
            await Task.Run(() => _firewall.RemoveRule(r.Name));
            Message = $"Deleted {r.Name}";
            await Refresh();
        }
        catch (Exception ex)
        {
            Message = $"Failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task Toggle()
    {
        if (Selected is not { } r) return;
        try
        {
            await Task.Run(() => _firewall.SetEnabled(r.Name, !r.Enabled));
            await Refresh();
        }
        catch (Exception ex)
        {
            Message = $"Failed: {ex.Message}";
        }
    }

    private static string? Blank(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}
