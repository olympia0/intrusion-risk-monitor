# Module: Windows security event collection

import json
import subprocess

MAX_EVENTS = 1000


class CollectionError(Exception):
    pass


def collect_events(hours=24):
    if not isinstance(hours, int) or not 1 <= hours <= 168:
        raise ValueError("Hours must be between 1 and 168.")

    command = r"""
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

    try {
        $null = Get-WinEvent -LogName Security -MaxEvents 1 `
            -ErrorAction Stop

        $events = Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            Id = 4624, 4625
            StartTime = (Get-Date).AddHours(-HOURS)
        } -MaxEvents EVENT_LIMIT -ErrorAction Stop

        $items = foreach ($event in $events) {
            [xml]$xml = $event.ToXml()
            $data = @{}

            foreach ($item in $xml.Event.EventData.Data) {
                $data[$item.GetAttribute("Name")] = $item.InnerText
            }

            [PSCustomObject]@{
                timestamp = $event.TimeCreated.ToUniversalTime().ToString("o")
                event_id = $event.Id
                record_id = $event.RecordId
                account = $data["TargetUserName"]
                source_ip = $data["IpAddress"]
                logon_type = $data["LogonType"]
            }
        }

        ConvertTo-Json -InputObject @($items) -Compress
    }
    catch {
        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
            Write-Output "[]"
        }
        elseif ($_.FullyQualifiedErrorId -match "UnauthorizedAccess|AccessDenied|SecurityException") {
            Write-Error "Insufficient permission to read Security log."
            exit 3
        }
        else {
            Write-Error "Security log collection failed."
            exit 4
        }
    }
    """

    command = command.replace("HOURS", str(hours))
    command = command.replace("EVENT_LIMIT", str(MAX_EVENTS))

    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive",
             "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CollectionError("Could not complete log collection.") from error

    if result.returncode == 3:
        raise CollectionError("Insufficient permissions.")

    if result.returncode != 0:
        raise CollectionError("Log collection failed.")

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise CollectionError("Invalid event data received.") from error


if __name__ == "__main__":
    try:
        events = collect_events(24)
        print(f"[OK] Events collected: {len(events)}")

        if len(events) >= MAX_EVENTS:
            print("[WARNING] Event limit reached.")

    except CollectionError as error:
        print(f"[ERROR] {error}")
        raise SystemExit(1)

