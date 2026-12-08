#requires -Version 5.1
# HvDash.Node - read-only collectors. Every function emits an envelope whose property names are
# snake_case and match the appliance's SQLite columns, so the ingest step is a mechanical upsert.
# Nothing here changes system state.
#
# RULE FOR THIS FILE: do not call Select-Object, Measure-Object, Get-Command, Get-Help, Get-FormatData, Out-Default, Clear-Host or Exit-PSSession.
# Inside a restricted (JEA) endpoint those eight are replaced, for module code too, by cut-down copies that lack most parameters ('A parameter cannot
# be found that matches parameter name First'), and they work normally everywhere else, so the problem only shows up on a real host. To take the first
# item use @(...)[0]; to count use @(...).Count. tests/test_hv_nodekit.py fails if one of them appears here.
#
# Every collector takes -Json. With it the envelope is returned as ONE compressed JSON string, which is
# what the Linux appliance asks for (it cannot rely on PowerShell object serialisation, and a plain string
# is the same in every remoting client). Without it the envelope is returned as an object, as before, for
# an administrator at a prompt and for tools/Invoke-HvDashProbe.ps1.

$script:SchemaVersion = 1

function ConvertTo-Epoch {
    param($Date)
    if ($null -eq $Date) { return $null }
    try {
        $d = [datetime]$Date
        if ($d.Year -lt 1971) { return $null }
        return [int64]([DateTimeOffset]$d.ToUniversalTime()).ToUnixTimeSeconds()
    } catch { return $null }
}

function New-Envelope {
    param([string]$Collector, $Data, [datetime]$Started)
    [pscustomobject]@{
        schema       = $script:SchemaVersion
        collector    = $Collector
        node         = $env:COMPUTERNAME
        collected_at = ConvertTo-Epoch (Get-Date)
        duration_ms  = [int]((Get-Date) - $Started).TotalMilliseconds
        data         = $Data
    }
}

function Out-HvDashResult {
    # One place decides the output form. -InputObject (not the pipeline) so a one-element array stays an array.
    param($Envelope, [bool]$AsJson)
    if ($AsJson) { return (ConvertTo-Json -InputObject $Envelope -Depth 8 -Compress) }
    return $Envelope
}

# What the folder scan may be pointed at. These strings are kept identical to the appliance's own rules
# (uapp/plugins/hyperv_dashboard/model.py); a test compares them. The endpoint must not be usable to browse the operating system.
$script:FolderFormPattern  = '^[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+(?:\\[^\\/:*?"<>|\r\n]+)*\\?)?$'
$script:FolderDenyPatterns = @(
    '^[A-Za-z]:\\(?:Windows|Program Files|Program Files \(x86\)|\$Recycle\.Bin|System Volume Information|Recovery|PerfLogs|Documents and Settings|Boot|Config\.Msi|MSOCache)(?:\\|$)',
    '^[A-Za-z]:\\Users(?:$|\\(?!Public(?:\\|$)))',
    '^[A-Za-z]:\\ProgramData(?:$|\\(?!Microsoft\\Windows\\Hyper-V(?:\\|$)))'
)

function Test-HvDashScanFolder {
    # Returns $null if the folder may be scanned, otherwise the reason it may not.
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or $Path.Length -gt 260) { return 'The path is empty or too long.' }
    if ($Path -notmatch $script:FolderFormPattern) { return 'Not a folder on a local drive (for example D:\VMs).' }
    if ($Path -match '\.\.') { return 'Path traversal is not allowed.' }
    foreach ($deny in $script:FolderDenyPatterns) {
        if ($Path -match $deny) { return 'That is an operating-system location.' }
    }
    if ($Path -match '^[A-Za-z]:\\$' -and $Path.Substring(0, 2) -ieq $env:SystemDrive) {
        return 'The whole system drive is not allowed; name the folder that holds the VMs.'
    }
    return $null
}

function ConvertTo-PhysicalDiskRow {
    param($Disk, [string]$NodeName)
    $rc = $Disk | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
    [pscustomobject]@{
        disk_id       = $Disk.UniqueId
        node_name     = $NodeName
        friendly_name = $Disk.FriendlyName
        serial        = $Disk.SerialNumber
        media_type    = [string]$Disk.MediaType
        bus_type      = [string]$Disk.BusType
        usage         = [string]$Disk.Usage
        size_bytes    = [int64]$Disk.Size
        health        = [string]$Disk.HealthStatus
        operational   = ([string[]]$Disk.OperationalStatus) -join ','
        wear_pct      = if ($rc) { $rc.Wear } else { $null }
        temperature_c = if ($rc) { $rc.Temperature } else { $null }
        read_errors   = if ($rc) { $rc.ReadErrorsTotal } else { $null }
        write_errors  = if ($rc) { $rc.WriteErrorsTotal } else { $null }
    }
}

function Get-OptionalClusterNode {
    # Returns $null on a standalone host instead of throwing.
    try { Get-ClusterNode -Name $env:COMPUTERNAME -ErrorAction Stop } catch { $null }
}

function Get-NodeDrainText {
    # Property name differs across Windows Server versions (DrainStatus vs NodeDrainStatus).
    param($Node)
    if ($null -eq $Node) { return $null }
    foreach ($n in 'DrainStatus', 'NodeDrainStatus') {
        if ($Node.PSObject.Properties[$n]) { return [string]$Node.$n }
    }
    return $null
}

# ------------------------------------------------------------------ 5 s tier
function Get-HvDashHostState {
    <# Host CPU/RAM, uptime and cluster node state for THIS node. #>
    [CmdletBinding()] param([switch]$Json)
    $t0 = Get-Date
    $os  = Get-CimInstance -ClassName Win32_OperatingSystem
    $cpu = Get-CimInstance -ClassName Win32_PerfFormattedData_HvStats_HyperVHypervisorLogicalProcessor `
              -Filter "Name='_Total'" -ErrorAction SilentlyContinue
    $node = Get-OptionalClusterNode
    $totalMb = [int]($os.TotalVisibleMemorySize / 1024)
    $freeMb  = [int]($os.FreePhysicalMemory / 1024)
    $data = [pscustomobject]@{
        name            = $env:COMPUTERNAME
        node_state      = if ($node) { [string]$node.State } else { 'Up' }
        drain_status    = Get-NodeDrainText $node
        uptime_seconds  = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds
        last_boot_time  = ConvertTo-Epoch $os.LastBootUpTime
        cpu_pct         = if ($cpu) { [double]$cpu.PercentTotalRunTime } else { $null }
        mem_used_mb     = $totalMb - $freeMb
        memory_total_mb = $totalMb
    }
    Out-HvDashResult (New-Envelope 'host_state' $data $t0) $Json.IsPresent
}

function Get-HvDashVmState {
    <# Fast VM state for VMs currently owned by THIS node (single Get-VM call). #>
    [CmdletBinding()] param([switch]$Json)
    $t0 = Get-Date
    $vms = @(Get-VM | ForEach-Object {
        [pscustomobject]@{
            vm_id              = $_.Id.ToString()
            name               = $_.Name
            state              = [string]$_.State
            health             = if ([string]$_.State -like '*Critical*') { 'Critical' } else { 'OK' }
            generation         = $_.Generation
            cpu_count          = $_.ProcessorCount
            cpu_pct            = [double]$_.CPUUsage
            memory_assigned_mb = [int]($_.MemoryAssigned / 1MB)
            memory_demand_mb   = [int]($_.MemoryDemand / 1MB)
            dynamic_memory     = [int][bool]$_.DynamicMemoryEnabled
            uptime_seconds     = [int64]$_.Uptime.TotalSeconds
            integration_state  = [string]$_.Heartbeat
            is_clustered       = [int][bool]$_.IsClustered
            status             = [string]$_.Status
        }
    })
    Out-HvDashResult (New-Envelope 'vm_state' $vms $t0) $Json.IsPresent
}

function Get-HvDashClusterState {
    <# Cluster, nodes, VM groups and CSV state. Run on ONE node per cycle. #>
    [CmdletBinding()] param([switch]$Json)
    $t0 = Get-Date
    try { $cl = Get-Cluster -ErrorAction Stop } catch {
        return Out-HvDashResult (New-Envelope 'cluster_state' ([pscustomobject]@{ is_clustered = 0 }) $t0) $Json.IsPresent
    }
    $nodes = @(Get-ClusterNode | ForEach-Object {
        [pscustomobject]@{
            node_id      = $_.Id.ToString()
            name         = $_.Name
            node_state   = [string]$_.State
            drain_status = Get-NodeDrainText $_
        }
    })
    $groups = @(Get-ClusterGroup | Where-Object GroupType -eq 'VirtualMachine' | ForEach-Object {
        [pscustomobject]@{
            name       = $_.Name
            state      = [string]$_.State
            owner_node = [string]$_.OwnerNode
        }
    })
    $csvs = @(Get-ClusterSharedVolume | ForEach-Object {
        $info = @($_.SharedVolumeInfo)[0]
        $redir = 'Direct'; $reason = $null
        try {
            $st = @(Get-ClusterSharedVolumeState -Name $_.Name -ErrorAction Stop)
            $bad = @($st | Where-Object { $_.StateInfo -ne 'Direct' })[0]
            if ($bad) {
                $redir  = [string]$bad.StateInfo
                $reason = if ($bad.FileSystemRedirectedIOReason -ne 'NotFileSystemRedirected') { [string]$bad.FileSystemRedirectedIOReason }
                          else { [string]$bad.BlockRedirectedIOReason }
            }
        } catch {}
        [pscustomobject]@{
            name              = $_.Name
            resource_state    = [string]$_.State
            io_mode           = $redir
            redirected_reason = $reason
            owner_node        = [string]$_.OwnerNode
            path              = if ($info) { [string]$info.FriendlyVolumeName } else { $null }
            size_bytes        = if ($info) { [int64]$info.Partition.Size } else { $null }
            free_bytes        = if ($info) { [int64]$info.Partition.FreeSpace } else { $null }
            fs_type           = if ($info) { [string]$info.Partition.FileSystem } else { $null }
            maintenance_mode  = if ($info) { [int][bool]$info.MaintenanceMode } else { 0 }
        }
    })
    $data = [pscustomobject]@{
        is_clustered = 1
        cluster_id   = $cl.Id.ToString()
        name         = $cl.Name
        fqdn         = if ($cl.Domain) { "$($cl.Name).$($cl.Domain)" } else { $cl.Name }
        s2d_enabled  = [int][bool]$cl.S2DEnabled
        nodes        = $nodes
        vm_groups    = $groups
        csvs         = $csvs
    }
    Out-HvDashResult (New-Envelope 'cluster_state' $data $t0) $Json.IsPresent
}

# ------------------------------------------------------------------ 5 m tier
function Get-HvDashStorageHealth {
    <# Pool, virtual disks, physical disks and storage jobs. Run on ONE node per cycle. #>
    [CmdletBinding()] param([switch]$Json)
    $t0 = Get-Date
    $pools = @(Get-StoragePool -IsPrimordial $false -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            pool_id         = $_.UniqueId
            name            = $_.FriendlyName
            health          = [string]$_.HealthStatus
            operational     = ([string[]]$_.OperationalStatus) -join ','
            size_bytes      = [int64]$_.Size
            allocated_bytes = [int64]$_.AllocatedSize
        }
    })
    $vdisks = @(Get-VirtualDisk -ErrorAction SilentlyContinue | ForEach-Object {
        $pool = @($_ | Get-StoragePool -ErrorAction SilentlyContinue | Where-Object { -not $_.IsPrimordial })[0]
        [pscustomobject]@{
            virtual_disk_id = $_.UniqueId
            pool_id         = if ($pool) { $pool.UniqueId } else { $null }
            name            = $_.FriendlyName
            resiliency      = [string]$_.ResiliencySettingName
            copies          = $_.NumberOfDataCopies
            columns         = $_.NumberOfColumns
            size_bytes      = [int64]$_.Size
            footprint_bytes = [int64]$_.FootprintOnPool
            provisioning    = [string]$_.ProvisioningType
            health          = [string]$_.HealthStatus
            operational     = ([string[]]$_.OperationalStatus) -join ','
        }
    })
    # Physical disks, attributed to the storage node they are connected to.
    $pdisks = @()
    foreach ($sn in @(Get-StorageNode -ErrorAction SilentlyContinue)) {
        foreach ($pd in @(Get-PhysicalDisk -StorageNode $sn -PhysicallyConnected -ErrorAction SilentlyContinue)) {
            $pdisks += ConvertTo-PhysicalDiskRow $pd (($sn.Name -split '\.')[0])
        }
    }
    # A host that is not in a cluster has no storage nodes to ask: its own disks are what Get-PhysicalDisk lists. (Never done on a
    # clustered node: a partial answer there would make the appliance forget the other nodes' disks.)
    if ($pdisks.Count -eq 0 -and -not (Get-OptionalClusterNode)) {
        foreach ($pd in @(Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
            $pdisks += ConvertTo-PhysicalDiskRow $pd $env:COMPUTERNAME
        }
    }
    $jobs = @(Get-StorageJob -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            job_id          = [string]$_.UniqueId
            name            = $_.Name
            state           = [string]$_.JobState
            percent         = $_.PercentComplete
            bytes_total     = $_.BytesTotal
            bytes_processed = $_.BytesProcessed
            started_at      = ConvertTo-Epoch $_.StartTime
        }
    })
    $data = [pscustomobject]@{
        pools = $pools; virtual_disks = $vdisks; physical_disks = $pdisks; jobs = $jobs
    }
    Out-HvDashResult (New-Envelope 'storage_health' $data $t0) $Json.IsPresent
}

# ----------------------------------------------------------------- 60 m tier
function Get-HvDashVmInventory {
    <# Per-VM disks, NICs, checkpoints and config path for VMs owned by THIS node. #>
    [CmdletBinding()] param([switch]$Json)
    $t0 = Get-Date
    $out = @(Get-VM | ForEach-Object {
        $vm = $_
        $disks = @($vm.HardDrives | ForEach-Object {
            [pscustomobject]@{
                controller_type     = [string]$_.ControllerType
                controller_number   = $_.ControllerNumber
                controller_location = $_.ControllerLocation
                path                = $_.Path
                is_pass_through     = 0
            }
        })
        $disks += @(Get-VMHardDiskDrive -VM $vm | Where-Object { $null -ne $_.DiskNumber } | ForEach-Object {
            [pscustomobject]@{
                controller_type     = [string]$_.ControllerType
                controller_number   = $_.ControllerNumber
                controller_location = $_.ControllerLocation
                path                = "PhysicalDisk$($_.DiskNumber)"
                is_pass_through     = 1
            }
        })
        $nics = @($vm.NetworkAdapters | ForEach-Object {
            $vl = $null
            try { $vl = (Get-VMNetworkAdapterVlan -VMNetworkAdapter $_ -ErrorAction Stop).AccessVlanId } catch {}
            [pscustomobject]@{
                adapter_id   = $_.Id
                name         = $_.Name
                mac          = $_.MacAddress
                vswitch_name = $_.SwitchName
                vlan_id      = $vl
                ip_addresses = @($_.IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
            }
        })
        $snap = @(Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue).Count
        [pscustomobject]@{
            vm_id            = $vm.Id.ToString()
            name             = $vm.Name
            config_path      = $vm.Path
            checkpoint_count = $snap
            primary_ip       = @($nics.ip_addresses)[0]
            disks            = $disks
            nics             = $nics
        }
    })
    Out-HvDashResult (New-Envelope 'vm_inventory' $out $t0) $Json.IsPresent
}

function Get-HvDashHostInfo {
    <# Static facts about THIS host: hardware, OS and network adapters. They change rarely, so the appliance
       collects them with the inventory tier rather than every few seconds. #>
    [CmdletBinding()] param([switch]$Json)
    $t0 = Get-Date
    $os   = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs   = Get-CimInstance -ClassName Win32_ComputerSystem
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    # Which Hyper-V virtual switch sits on which physical adapter (a SET team lists several).
    $switchOf = @{}
    foreach ($sw in @(Get-VMSwitch -ErrorAction SilentlyContinue)) {
        $descs = @($sw.NetAdapterInterfaceDescriptions) + @($sw.NetAdapterInterfaceDescription)
        foreach ($d in $descs) { if ($d) { $switchOf[[string]$d] = [string]$sw.Name } }
    }
    $nics = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            nic_id         = [string]$_.InterfaceGuid
            name           = $_.Name
            description    = $_.InterfaceDescription
            mac            = $_.MacAddress
            link_speed_bps = if ($null -ne $_.Speed) { [int64]$_.Speed } else { $null }
            status         = [string]$_.Status
            is_virtual     = [int][bool]$_.Virtual
            vswitch_name   = $switchOf[[string]$_.InterfaceDescription]
        }
    })
    $fqdn = if ($cs.PartOfDomain -and $cs.Domain) { "$($cs.DNSHostName).$($cs.Domain)" } else { $env:COMPUTERNAME }
    $data = [pscustomobject]@{
        name            = $env:COMPUTERNAME
        fqdn            = $fqdn
        os_version      = "$($os.Caption) $($os.Version)"
        manufacturer    = $cs.Manufacturer
        model           = $cs.Model
        serial          = if ($bios) { $bios.SerialNumber } else { $null }
        logical_cpus    = $cs.NumberOfLogicalProcessors
        memory_total_mb = [int]($os.TotalVisibleMemorySize / 1024)
        nics            = $nics
    }
    Out-HvDashResult (New-Envelope 'host_info' $data $t0) $Json.IsPresent
}

function Get-HvDashLocalVolumes {
    <# The fixed local disks of THIS host that have a drive letter: size and free space. On a host that is not in a cluster these are
       its storage, so the appliance watches them like cluster volumes. (A disk mounted only in a folder has no letter and is not
       listed; a cluster's shared volumes come from Get-HvDashClusterState.) #>
    [CmdletBinding()] param([switch]$Json)
    $t0  = Get-Date
    $sys = $env:SystemDrive
    $vols = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            volume_id  = [string]$_.DeviceID
            name       = [string]$_.DeviceID
            path       = [string]$_.DeviceID
            label      = [string]$_.VolumeName
            fs_type    = [string]$_.FileSystem
            size_bytes = if ($null -ne $_.Size) { [int64]$_.Size } else { $null }
            free_bytes = if ($null -ne $_.FreeSpace) { [int64]$_.FreeSpace } else { $null }
            is_system  = [int]([string]$_.DeviceID -ieq $sys)
        }
    })
    Out-HvDashResult (New-Envelope 'host_volumes' $vols $t0) $Json.IsPresent
}

function Get-HvDashVhdScan {
    <#
      Enumerates VM disk / change-tracking files and reads VHD metadata. Two ways to call it:
        -CsvPath  a cluster shared volume root, C:\ClusterStorage\<volume>. Run on the node that OWNS the volume.
        -Folder   folders on a host that is NOT in a cluster (where its VMs live). Each must pass Test-HvDashScanFolder: a folder on
                  a local drive, not an operating-system location, and never the whole system drive.
      Both are validated so the JEA endpoint cannot be used to browse arbitrary folders. Only files with disk / tracking extensions
      are reported, and nothing is read from them but the VHD header.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Csv')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Csv')]
        [ValidatePattern('^[A-Za-z]:\\ClusterStorage\\[^\\]+$')]
        [ValidateScript({ if ($_ -match '\.\.') { throw "Path traversal is not allowed: $_" } else { $true } })]
        [string[]]$CsvPath,
        [Parameter(Mandatory, ParameterSetName = 'Folder')]
        [ValidateScript({ $why = Test-HvDashScanFolder $_; if ($why) { throw "$why ($_)" } else { $true } })]
        [string[]]$Folder,
        [switch]$Json
    )
    $t0 = Get-Date
    $diskExt  = '.vhd','.vhdx','.avhd','.avhdx'
    $otherExt = '.rct','.mrt','.vmrs','.vmgs'
    # [List[object]]::new(), NOT New-Object: wrapping a list made by New-Object in @(...) throws 'Argument types do not match' on some PowerShell builds
    # (PowerShell issue 27558), found on a real host. Take the array with .ToArray() below, never @($files).
    $files = [System.Collections.Generic.List[object]]::new()
    $roots = if ($PSCmdlet.ParameterSetName -eq 'Folder') { $Folder } else { $CsvPath }
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue |
            Where-Object { $diskExt -contains $_.Extension.ToLower() -or $otherExt -contains $_.Extension.ToLower() } |
            ForEach-Object {
                $ext  = $_.Extension.ToLower()
                $item = [ordered]@{
                    csv_path        = $root
                    path            = $_.FullName
                    folder          = $_.DirectoryName
                    file_kind       = $ext.TrimStart('.')
                    vhd_type        = $null
                    parent_path     = $null
                    size_bytes      = $null
                    file_size_bytes = [int64]$_.Length
                    created_at      = ConvertTo-Epoch $_.CreationTimeUtc
                    modified_at     = ConvertTo-Epoch $_.LastWriteTimeUtc
                    is_readable     = $null
                    read_error      = $null
                }
                if ($diskExt -contains $ext) {
                    try {
                        $v = Get-VHD -Path $_.FullName -ErrorAction Stop
                        $item.vhd_type        = [string]$v.VhdType
                        $item.parent_path     = if ($v.ParentPath) { [string]$v.ParentPath } else { $null }
                        $item.size_bytes      = [int64]$v.Size
                        $item.file_size_bytes = [int64]$v.FileSize
                        $item.is_readable     = 1
                    } catch {
                        # A failed read is data, not an exception (in-use / corrupt / locked).
                        $item.is_readable = 0
                        $item.read_error  = $_.Exception.Message
                    }
                }
                $files.Add([pscustomobject]$item)
            }
    }
    Out-HvDashResult (New-Envelope 'vhd_scan' $files.ToArray() $t0) $Json.IsPresent
}

Export-ModuleMember -Function Get-HvDashHostState, Get-HvDashVmState, Get-HvDashClusterState,
                              Get-HvDashStorageHealth, Get-HvDashVmInventory, Get-HvDashHostInfo,
                              Get-HvDashLocalVolumes, Get-HvDashVhdScan
