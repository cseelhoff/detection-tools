# Run on the NON-DOMAIN-JOINED workstation to allow PSRemoting to a domain-joined machine

$creds = Get-Credential -Message "Enter domain credentials (DOMAIN\Username)"
# Step 1: Add the remote machine to TrustedHosts (replace with actual hostname or IP)
Set-Item WSMan:\localhost\Client\TrustedHosts -Value "192.0.2.10"

Set-Item WSMan:\localhost\Client\TrustedHosts -Value "192.0.2.10"
$cimSession = New-CimSession -ComputerName '192.0.2.10'
$records = Get-CimInstance -CimSession $cimSession -Namespace "root\MicrosoftDNS" -ClassName "MicrosoftDNS_AType" 
$records | Select-Object -Property * -ExcludeProperty CimClass, CimInstanceProperties, CimSystemProperties | ConvertTo-Json -Depth 1 | Out-File "dns_a.json"
Get-Content .\dns_a.json | convertfrom-json | Out-GridView

# # QUERY ACTIVE DIRECTORY
# $domainEntry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://192.0.2.10",$creds.UserName,$creds.GetNetworkCredential().Password)
# $searcher = New-Object System.DirectoryServices.DirectorySearcher($domainEntry)
# $searcher.PageSize = 1000
# $searcher.Filter = "(|(objectCategory=person)(objectCategory=computer)(objectCategory=group)(objectCategory=organizationalUnit))"
# $searcher.PropertiesToLoad.AddRange(@("name","samAccountName","objectClass","distinguishedName","userPrincipalName","lastLogonTimestamp"))
# $all_ad = $searcher.FindAll()
# $all_ad | Select-Object -ExpandProperty Properties | convertto-json -depth 1 | out-file "ad.json"
# Get-Content .\ad.json | convertfrom-json | Out-GridView