@{
    RootModule        = 'HvDash.Node.psm1'
    ModuleVersion     = '0.3.3'
    GUID              = 'b3a6f0d2-5c1e-4f6a-9a57-2d8e4c7b1a10'
    Author            = 'HvDash'
    Description       = 'Read-only collectors for the Hyper-V Dashboard appliance plugin. Runs on each Hyper-V node inside a JEA endpoint.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Get-HvDashHostState',
        'Get-HvDashVmState',
        'Get-HvDashClusterState',
        'Get-HvDashStorageHealth',
        'Get-HvDashVmInventory',
        'Get-HvDashHostInfo',
        'Get-HvDashLocalVolumes',
        'Get-HvDashVhdScan'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
