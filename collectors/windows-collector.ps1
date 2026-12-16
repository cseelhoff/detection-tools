<#
.SYNOPSIS
    Windows Collector - Standalone endpoint data collection script.
.DESCRIPTION
    Collects comprehensive Windows system state and saves as JSON.
    Can be run directly, deployed via PSRemoting, or uploaded via SSH+SFTP.
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File windows-collector.ps1
    powershell.exe -ExecutionPolicy Bypass -File windows-collector.ps1 -OutputDir C:\Temp
#>
param(
    [string]$OutputDir = $env:TEMP,
    [bool]$ReturnObject = $false
)

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = $env:TEMP
}

function Invoke-EmbeddedAutoruns {
    [CmdletBinding()]
    param(
        [string[]]$Categories = @('Logon','Explorer','Internet Explorer','Scheduled Tasks','Services','Drivers','Codecs','Boot Execute','Image Hijacks','AppInit','Known DLLs','Winlogon','Winsock Providers','Print Monitors','LSA Providers','Network Providers','WMI','Office','Packaged Apps'),
        [switch]$CurrentUserOnly,
        [switch]$IncludeUnhashed
    )

    $ErrorActionPreference = 'Stop'
    $rows = [System.Collections.Generic.List[object]]::new()
    $scanErrors = [System.Collections.Generic.List[object]]::new()
    $cache = @{}
    $category = 'Initialization'
    $profile = 'System-wide'
    $userRoot = $null
    $classesRoot = $null
    $profilePath = $env:USERPROFILE
    $machine = $null
    $usersRoot = $null
    $system32 = Join-Path $env:WINDIR 'System32'
    $syswow64 = Join-Path $env:WINDIR 'Syswow64'

    function Add-ScanError([string]$Location, $Failure) {
        $scanErrors.Add([pscustomobject]@{
            Category = $category
            Profile = $profile
            Location = $Location
            Message = [string]$Failure
        })
    }
    # Native helpers cover registry handles/timestamps, trust, resources and PE metadata.
    try {
        $serviceAssembly = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'System.ServiceProcess' } else { 'System.ServiceProcess.ServiceController' }
        Add-Type -AssemblyName $serviceAssembly
        if (-not ('EmbeddedAutoruns.Native' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
namespace EmbeddedAutoruns {
    public static class Native {
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct FileInfo {
            public uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] public string Path;
            public IntPtr Handle, Subject;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct TrustData {
            public uint Size;
            public IntPtr Policy, Client;
            public uint UI, Revocation, Choice;
            public IntPtr File;
            public uint StateAction;
            public IntPtr State, URL;
            public uint Flags, UIContext;
        }
        [DllImport("wintrust.dll", ExactSpelling=true)]
        static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);
        [DllImport("shlwapi.dll", CharSet=CharSet.Unicode)]
        static extern int SHLoadIndirectString(string source, StringBuilder output, uint count, IntPtr reserved);
        public static string ResourceString(string source) {
            if (String.IsNullOrEmpty(source) || source[0]!='@') return source;
            var output=new StringBuilder(32768);
            int status=SHLoadIndirectString(source,output,(uint)output.Capacity,IntPtr.Zero);
            if(status<0) Marshal.ThrowExceptionForHR(status);
            return output.ToString();
        }
        public static string[] EmbeddedSignature(string path) {
            X509Certificate2 certificate;
            // These certificate APIs also work on Windows PowerShell's .NET Framework.
#pragma warning disable
            try {
                using(var signed=X509Certificate.CreateFromSignedFile(path)) certificate=new X509Certificate2(signed);
            }
#pragma warning restore
            catch(CryptographicException ex) {
                if(ex.HResult==unchecked((int)0x80092009) || ex.HResult==unchecked((int)0x800B0100)) return null;
                throw;
            }
            using(certificate) {
                var info=new FileInfo { Size=(uint)Marshal.SizeOf(typeof(FileInfo)), Path=path };
                IntPtr memory=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FileInfo)));
                var data=new TrustData { Size=(uint)Marshal.SizeOf(typeof(TrustData)), UI=2,
                    Choice=1, File=memory, StateAction=1, Flags=0x1000 };
                var action=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                try {
                    Marshal.StructureToPtr(info,memory,false);
                    int status=WinVerifyTrust(new IntPtr(-1),ref action,ref data);
                    return new[]{status==0 ? "(Verified)" : "(Not verified)",
                        certificate.GetNameInfo(X509NameType.SimpleName,false),
                        String.Equals(certificate.Subject,certificate.Issuer,StringComparison.OrdinalIgnoreCase) ? "SelfIssued" : ""};
                } finally {
                    data.StateAction=2;
                    WinVerifyTrust(new IntPtr(-1),ref action,ref data);
                    Marshal.DestroyStructure(memory,typeof(FileInfo));
                    Marshal.FreeHGlobal(memory);
                }
            }
        }
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
        static extern int RegQueryInfoKey(SafeRegistryHandle key, IntPtr cls, IntPtr clsLen,
            IntPtr reserved, IntPtr subkeys, IntPtr maxSubkey, IntPtr maxClass,
            IntPtr values, IntPtr maxName, IntPtr maxData, IntPtr security, out long time);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
        static extern int RegLoadAppKey(string file, out SafeRegistryHandle key,
            int access, int options, int reserved);
        public static DateTime KeyTime(RegistryKey key) {
            long time;
            int error = RegQueryInfoKey(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, out time);
            if (error != 0) throw new Win32Exception(error);
            return DateTime.FromFileTime(time);
        }
        public static RegistryKey LoadHive(string file) {
            SafeRegistryHandle handle;
            int error = RegLoadAppKey(file, out handle, 0x20019, 0, 0);
            if (error != 0) { if (handle != null) handle.Dispose(); throw new Win32Exception(error); }
            try { return RegistryKey.FromHandle(handle, RegistryView.Registry64); }
            catch { handle.Dispose(); throw; }
        }
    }
    public sealed class PeHashes {
        public string SHA1 = "", SHA256 = "", Imports = "";
        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }
        static void Check(byte[] b, long offset, long count) {
            if (offset < 0 || count < 0 || offset > b.LongLength - count)
                throw new InvalidDataException("PE field extends beyond the file.");
        }
        static uint U32(byte[] b, int p) { Check(b,p,4); return BitConverter.ToUInt32(b,p); }
        static ushort U16(byte[] b, int p) { Check(b,p,2); return BitConverter.ToUInt16(b,p); }
        static int Offset(uint rva, byte[] b, int section, int count, uint headers) {
            if (rva < headers) { Check(b,rva,1); return checked((int)rva); }
            for (int i=0; i<count; i++) {
                int s=section+i*40;
                uint va=U32(b,s+12), size=U32(b,s+16);
                if (rva >= va && (ulong)rva < (ulong)va+size) {
                    long p=(long)U32(b,s+20)+rva-va; Check(b,p,1); return checked((int)p);
                }
            }
            throw new InvalidDataException("Unmapped PE RVA.");
        }
        static string Z(byte[] b, int p) {
            Check(b,p,1); int end=p;
            while (end<b.Length && b[end]!=0) end++;
            if (end==b.Length) throw new InvalidDataException("Unterminated PE string.");
            return Encoding.ASCII.GetString(b,p,end-p);
        }
        static readonly Dictionary<string,Dictionary<uint,string>> ordinals =
            new Dictionary<string,Dictionary<uint,string>>();
        static string OrdinalName(string dll, uint ordinal) {
            if(dll!="ws2_32" && dll!="wsock32" && dll!="oleaut32") return "ord"+ordinal;
            Dictionary<uint,string> names;
            if(!ordinals.TryGetValue(dll,out names)) {
                names=new Dictionary<uint,string>();
                string path=Path.Combine(Environment.SystemDirectory,dll+".dll");
                if(File.Exists(path)) {
                    byte[] b=File.ReadAllBytes(path);
                    int pe=checked((int)U32(b,60)), opt=pe+24, n=U16(b,pe+6);
                    int section=opt+U16(b,pe+20), dirs=opt+(U16(b,opt)==0x20b ? 112 : 96);
                    uint headers=U32(b,opt+60);
                    int export=Offset(U32(b,dirs),b,section,n,headers);
                    uint first=U32(b,export+16), count=U32(b,export+24);
                    int nameTable=Offset(U32(b,export+32),b,section,n,headers);
                    int ordinalTable=Offset(U32(b,export+36),b,section,n,headers);
                    for(uint i=0;i<count;i++) {
                        string name=Z(b,Offset(U32(b,checked(nameTable+(int)i*4)),b,section,n,headers));
                        names[first+U16(b,checked(ordinalTable+(int)i*2))]=name.ToLowerInvariant();
                    }
                }
                ordinals.Add(dll,names);
            }
            string value;
            return names.TryGetValue(ordinal,out value) ? value : "ord"+ordinal;
        }
        public static PeHashes Read(byte[] b) {
            var result=new PeHashes();
            if (b.Length<64 || b[0]!=77 || b[1]!=90) return result;
            int pe=checked((int)U32(b,60));
            if (U32(b,pe)!=0x4550) return result;
            int n=U16(b,pe+6), opt=pe+24, optSize=U16(b,pe+20);
            ushort magic=U16(b,opt);
            if (magic!=0x10b && magic!=0x20b) return result;
            int dirs=opt+(magic==0x20b ? 112 : 96), section=opt+optSize;
            uint headers=U32(b,opt+60), dirCount=U32(b,dirs-4);
            Check(b,section,(long)n*40); Check(b,0,headers);
            int checksum=opt+64, security=dirs+32;
            uint cert=dirCount>4 ? U32(b,security) : 0;
            uint certSize=dirCount>4 ? U32(b,security+4) : 0;
            var ranges=new List<Tuple<int,int>>();
            ranges.Add(Tuple.Create(0,checksum));
            if (dirCount>4) {
                ranges.Add(Tuple.Create(checksum+4,security-checksum-4));
                ranges.Add(Tuple.Create(security+8,checked((int)headers)-security-8));
            } else ranges.Add(Tuple.Create(checksum+4,checked((int)headers)-checksum-4));
            long hashed=headers;
            var sections=new List<Tuple<int,int>>();
            for(int i=0;i<n;i++) {
                int s=section+i*40; uint size=U32(b,s+16);
                if(size>0) sections.Add(Tuple.Create(checked((int)U32(b,s+20)),checked((int)size)));
            }
            foreach(var s in sections.OrderBy(s=>s.Item1)) { ranges.Add(s); hashed+=s.Item2; }
            // Authenticode excludes the certificate table, but includes non-certificate overlay data.
            if (hashed < b.LongLength) {
                if(certSize>0) {
                    Check(b,cert,certSize);
                    if(cert<hashed) throw new InvalidDataException("Overlapping PE certificate table.");
                    if(cert>hashed) ranges.Add(Tuple.Create(checked((int)hashed),checked((int)(cert-hashed))));
                    long tail=(long)cert+certSize;
                    if(tail<b.LongLength) ranges.Add(Tuple.Create(checked((int)tail),checked((int)(b.LongLength-tail))));
                } else ranges.Add(Tuple.Create(checked((int)hashed),checked((int)(b.LongLength-hashed))));
            }
            using(var sha1=System.Security.Cryptography.SHA1.Create())
            using(var sha256=System.Security.Cryptography.SHA256.Create()) {
                foreach(var r in ranges) {
                    Check(b,r.Item1,r.Item2);
                    sha1.TransformBlock(b,r.Item1,r.Item2,null,0);
                    sha256.TransformBlock(b,r.Item1,r.Item2,null,0);
                }
                if(certSize==0 && b.Length%8!=0) {
                    var padding=new byte[8-b.Length%8];
                    sha1.TransformBlock(padding,0,padding.Length,null,0);
                    sha256.TransformBlock(padding,0,padding.Length,null,0);
                }
                sha1.TransformFinalBlock(new byte[0],0,0); sha256.TransformFinalBlock(new byte[0],0,0);
                result.SHA1=Hex(sha1.Hash); result.SHA256=Hex(sha256.Hash);
            }
            var imports=new List<string>();
            uint importRva=dirCount>1 ? U32(b,dirs+8) : 0;
            if(importRva!=0) {
                int descriptor=Offset(importRva,b,section,n,headers);
                for(int d=descriptor; ; d=checked(d+20)) {
                    Check(b,d,20);
                    uint original=U32(b,d), name=U32(b,d+12), first=U32(b,d+16);
                    if(original==0 && name==0 && first==0) break;
                    string dll=Z(b,Offset(name,b,section,n,headers)).ToLowerInvariant();
                    int dot=dll.LastIndexOf('.');
                    if(dot>=0 && new[]{".dll",".sys",".ocx"}.Contains(dll.Substring(dot))) dll=dll.Substring(0,dot);
                    int thunk=Offset(original!=0 ? original : first,b,section,n,headers);
                    int width=magic==0x20b ? 8 : 4;
                    for(int t=thunk; ; t=checked(t+width)) {
                        Check(b,t,width);
                        ulong value=width==8 ? BitConverter.ToUInt64(b,t) : U32(b,t);
                        if(value==0) break;
                        ulong ordinalFlag=width==8 ? 0x8000000000000000UL : 0x80000000UL;
                        string symbol=(value & ordinalFlag)!=0
                            ? OrdinalName(dll,(uint)(value & 0xffff))
                            : Z(b,checked(Offset(checked((uint)value),b,section,n,headers)+2)).ToLowerInvariant();
                        imports.Add(dll+"."+symbol);
                    }
                }
            }
            if(imports.Count>0) using(var md5=MD5.Create())
                result.Imports=Hex(md5.ComputeHash(Encoding.ASCII.GetBytes(String.Join(",",imports))));
            return result;
        }
    }
}
'@ -ErrorAction Stop
        }
        $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
        $usersRoot = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users','Registry64')
        $userRoot = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser','Registry64')
    } catch {
        Add-ScanError 'Native initialization' $_.Exception.Message
        return [pscustomobject]@{ Entries = @(); Errors = $scanErrors.ToArray() }
    }

    function Open-AutorunKey([string]$Path) {
        $split = $Path.IndexOf('\')
        $hive = $Path.Substring(0,$split)
        $sub = $Path.Substring($split+1)
        try {
            switch ($hive) {
                'HKLM' { return $machine.OpenSubKey($sub) }
                'HKCU' {
                    if ($sub.StartsWith('Software\Classes\',[StringComparison]::OrdinalIgnoreCase) -and $classesRoot) {
                        return $classesRoot.OpenSubKey($sub.Substring(17))
                    }
                    if ($userRoot) { return $userRoot.OpenSubKey($sub) }
                }
            }
        } catch { Add-ScanError $Path $_.Exception.Message }
    }
    function Get-AutorunValue([string]$Path, [string]$Name = '') {
        $key = Open-AutorunKey $Path
        if ($key) {
            try { return ,$key.GetValue($Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
            finally { $key.Dispose() }
        }
    }
    function Get-AutorunSubkeys([string]$Path) {
        $key = Open-AutorunKey $Path
        if ($key) {
            try { $key.GetSubKeyNames() }
            finally { $key.Dispose() }
        }
    }
    function Expand-AutorunEnvironment([string]$Text) {
        $expanded = $Text
        if ($profile -ne 'System-wide') {
            $values = @{
                USERPROFILE = $profilePath
                APPDATA = "$profilePath\AppData\Roaming"
                LOCALAPPDATA = "$profilePath\AppData\Local"
                HOMEDRIVE = [IO.Path]::GetPathRoot($profilePath).TrimEnd('\')
                HOMEPATH = $profilePath.Substring([IO.Path]::GetPathRoot($profilePath).Length-1)
            }
            foreach ($name in $values.Keys) {
                $replacement = [string]$values[$name]
                $expanded = [regex]::Replace($expanded,"%$name%",[System.Text.RegularExpressions.MatchEvaluator]{param($m) $replacement},'IgnoreCase')
            }
        }
        [Environment]::ExpandEnvironmentVariables($expanded)
    }
    function Find-AutorunImage([string]$Candidate, [bool]$PreferSystem32, [bool]$Wow) {
        if (-not $Candidate) { return '' }
        if ([IO.File]::Exists($Candidate)) { return $Candidate }
        $exts = @('','.exe','.dll','.sys','.com','.bat','.cmd')
        $sys = if ($Wow -and [Environment]::Is64BitOperatingSystem) { $syswow64 } else { "$env:WINDIR\system32" }
        if ($Wow -and $category -eq 'Codecs') { $sys = "$env:WINDIR\SysWOW64" }
        if ($category -eq 'Boot Execute') { $sys = $system32 }
        if ($Candidate -notmatch '^[A-Za-z]:') {
            $dirs = if ($PreferSystem32) { @($sys,"$sys\drivers",$env:WINDIR) } else { @($env:WINDIR,$sys) }
            foreach ($dir in $dirs) {
                foreach ($ext in $exts) {
                    $p = "$dir\$Candidate$ext"
                    if ([IO.File]::Exists($p)) { return $p }
                }
            }
            foreach ($ext in @('.exe','.dll')) {
                foreach ($dir in @([Environment]::CurrentDirectory,$system32,$env:WINDIR) + @($env:PATH -split ';')) {
                    if (-not $dir) { continue }
                    $p = "$($dir.Trim('"'))\$Candidate"
                    if (-not [IO.Path]::GetExtension($Candidate)) { $p += $ext }
                    if ([IO.File]::Exists($p)) { return $p }
                }
            }
        } else {
            foreach ($ext in $exts | Select-Object -Skip 1) {
                if ([IO.File]::Exists("$Candidate$ext")) { return "$Candidate$ext" }
            }
        }
        return ''
    }
    function Resolve-AutorunResource([string]$Text) {
        $original = $Text
        if ($Text -match '^@[^,]+\.inf,.*?;(.*)$') { return $Matches[1] }
        if ($Text -match '^@(.+),(-\d+)$') {
            $module = Resolve-AutorunImage $Matches[1]
            $Text = "@$module,$($Matches[2])"
        }
        try { return [EmbeddedAutoruns.Native]::ResourceString((Expand-AutorunEnvironment $Text)) }
        catch { Add-ScanError $original $_.Exception.Message; return $original }
    }
    function Resolve-AutorunImage([string]$Launch, [bool]$PreferSystem32 = $true, [bool]$Wow = $false) {
        $s = (Expand-AutorunEnvironment $Launch).Trim()
        if (-not $s) { return '' }
        if ($s.StartsWith('\??\') -or $s.StartsWith('\\?\')) { $s = $s.Substring(4) }
        if ($s.StartsWith('\SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) { $s = $env:WINDIR + $s.Substring(11) }
        elseif ($s.StartsWith('SystemRoot\',[StringComparison]::OrdinalIgnoreCase)) { $s = "$env:WINDIR\" + $s.Substring(11) }
        if ($s.StartsWith('@')) { $s = $s.Substring(1) }
        if ($Wow -and [Environment]::Is64BitOperatingSystem) {
            $s = [regex]::Replace($s,'(?i)' + [regex]::Escape("$env:WINDIR\System32\"),[Text.RegularExpressions.MatchEvaluator]{param($m) "$syswow64\"})
        }
        if ($s -match '^"([^"]+)"') {
            $candidate = $Matches[1]
            $found = Find-AutorunImage $candidate $PreferSystem32 $Wow
            if ($found) { return $found }
            return $candidate
        }
        $found = Find-AutorunImage $s $PreferSystem32 $Wow
        if ($found) { return $found }
        foreach ($m in [regex]::Matches($s,'[ ,\t]')) {
            $found = Find-AutorunImage $s.Substring(0,$m.Index).Trim() $PreferSystem32 $Wow
            if ($found) { return $found }
        }
        return ($s -split '[ ,\t]',2)[0]
    }
    function Resolve-AutorunClsid([string]$Clsid, [bool]$Wow = $false, [bool]$LaunchPath = $false) {
        if (-not $Clsid) { return '' }
        $base = "HKLM\SOFTWARE\Classes\CLSID\$Clsid"
        foreach ($server in @('InprocServer32','LocalServer32','InprocHandler32')) {
            $val = Get-AutorunValue "$base\$server"
            if ($Wow -and ($category -eq 'Internet Explorer' -or -not $val)) {
                $wowValue = Get-AutorunValue "HKLM\SOFTWARE\Wow6432Node\Classes\CLSID\$Clsid\$server"
                if ($wowValue) { $val = $wowValue }
            }
            if (-not $val) { $val = Get-AutorunValue "HKCU\Software\Classes\CLSID\$Clsid\$server" }
            if ($val -is [string] -and $val) { return Resolve-AutorunImage $val $true ($Wow -and -not $LaunchPath) }
        }
        return ''
    }
    function Add-AutorunEntry(
        [string]$Location, [string]$Name, [string]$Launch, [string]$Image,
        [bool]$Enabled = $true, [string]$FallbackDescription = ''
    ) {
        $row = [ordered]@{
            Time = ''; 'Entry Location' = $Location; Entry = $Name
            Enabled = $(if ($Enabled) { 'enabled' } else { 'disabled' })
            Category = $category; Profile = $profile; Signer = ''
            Description = $FallbackDescription; Company = ''; 'Image Path' = $Image
            Version = ''; 'Launch String' = $Launch
            MD5 = ''; 'SHA-1' = ''; 'PESHA-1' = ''; 'PESHA-256' = ''; 'SHA-256' = ''; IMP = ''
        }
        if ($Image) {
            if (-not $cache.ContainsKey($Image)) {
                $meta = @{}
                try {
                    $file = Get-Item -LiteralPath $Image -Force -ErrorAction Stop
                    if ($file.PSIsContainer) { throw "Image is a directory: $Image" }
                    $meta.Time = $file.LastWriteTime.ToString('M/d/yyyy h:mm:ss tt',[Globalization.CultureInfo]::InvariantCulture)
                    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($Image)
                    $meta.Description = [string]$version.FileDescription
                    $meta.Company = ([string]$version.CompanyName).Trim()
                    $meta.Version = ''
                    if ($version.FileVersion) {
                        $meta.Version = '{0}.{1}.{2}.{3}' -f $version.FileMajorPart,$version.FileMinorPart,$version.FileBuildPart,$version.FilePrivatePart
                    }
                    try {
                        $embedded = [EmbeddedAutoruns.Native]::EmbeddedSignature($Image)
                        if ($embedded -and $embedded[2] -ne 'SelfIssued') {
                            $meta.Signer = $embedded[0] + ' ' + $embedded[1]
                        } else {
                            $sig = Get-AuthenticodeSignature -LiteralPath $Image -ErrorAction Stop
                            $meta.Signer = if ($sig.Status -eq 'Valid') { '(Verified)' } else { '(Not verified)' }
                            if ($sig.SignerCertificate) {
                                $meta.Signer += ' ' + $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
                            }
                            # Prefer a published catalog over a machine-local test certificate.
                            if ($embedded -and ($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Catalog')) {
                                $meta.Signer = $embedded[0] + ' ' + $embedded[1]
                            }
                        }
                        if ($meta.Signer.StartsWith('(Verified) ')) { $meta.Company = $meta.Signer }
                        else { $meta.Company = '(Not Verified) ' + $meta.Company; $meta.Signer = '(Not verified) ' + $meta.Company }
                    } catch { Add-ScanError $Image $_.Exception.Message }
                    $stream = [IO.File]::Open($Image,'Open','Read',([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    try {
                        foreach ($algorithm in @('MD5','SHA1','SHA256')) {
                            $hasher = [Security.Cryptography.HashAlgorithm]::Create($algorithm)
                            try {
                                $stream.Position = 0
                                $column = @{ MD5 = 'MD5'; SHA1 = 'SHA-1'; SHA256 = 'SHA-256' }[$algorithm]
                                $meta[$column] = [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-','')
                            } finally { $hasher.Dispose() }
                        }
                        $stream.Position = 0
                        if ($stream.Length -gt [int]::MaxValue) { throw 'Image is too large for PE metadata parsing.' }
                        $bytes = [byte[]]::new([int]$stream.Length)
                        $read = 0
                        while ($read -lt $bytes.Length) {
                            $n = $stream.Read($bytes,$read,$bytes.Length-$read)
                            if (-not $n) { throw 'Image changed or was truncated while reading.' }
                            $read += $n
                        }
                        try {
                            $pe = [EmbeddedAutoruns.PeHashes]::Read($bytes)
                            $meta['PESHA-1'] = $pe.SHA1
                            $meta['PESHA-256'] = $pe.SHA256
                            $meta.IMP = $pe.Imports
                        } catch { Add-ScanError $Image $_.Exception.Message }
                    } finally { $stream.Dispose() }
                } catch {
                    Add-ScanError $Image $_.Exception.Message
                    if (-not [IO.File]::Exists($Image)) { $meta['Image Path'] = "File not found: $Image" }
                }
                $cache[$Image] = $meta
            }
            foreach ($field in $cache[$Image].Keys) {
                if ($field -eq 'Description' -and -not $cache[$Image][$field]) { continue }
                $row[$field] = [string]$cache[$Image][$field]
            }
        }
        if ($FallbackDescription -and $category -in 'Scheduled Tasks','Services','Drivers','Packaged Apps','Network Providers') {
            if ($category -in 'Services','Drivers' -and $FallbackDescription.EndsWith(': ')) {
                $row.Description = $FallbackDescription + [string]$cache[$Image].Description
            } else { $row.Description = $FallbackDescription }
        }
        if ($row.MD5 -or $IncludeUnhashed) { $rows.Add([pscustomobject]$row) }
    }
    function Read-AutorunValues([string]$Path, [bool]$PreferSystem32 = $false, [bool]$Wow = $false, [bool]$SkipDefault = $false) {
        $key = Open-AutorunKey $Path
        if (-not $key) { return }
        try {
            foreach ($name in $key.GetValueNames()) {
                if ($SkipDefault -and -not $name) { continue }
                $val = $key.GetValue($name,$null,'DoNotExpandEnvironmentNames')
                if ($val -isnot [string] -or -not $val.Trim()) { continue }
                Add-AutorunEntry $Path $name $val.Trim() (Resolve-AutorunImage $val $PreferSystem32 $Wow)
            }
        } finally { $key.Dispose() }
    }
    function Read-AutorunDelimited([string]$Path, [string]$Name, [string]$Delimiter = '', [bool]$Wow = $false, [bool]$PreferSystem32 = $true) {
        $val = Get-AutorunValue $Path $Name
        foreach ($item in @($val)) {
            if ($item -isnot [string]) { continue }
            $parts = if ($Delimiter) { $item.Split([char[]]$Delimiter,[StringSplitOptions]::RemoveEmptyEntries) } else { @($item) }
            foreach ($part in $parts) {
                $token = $part.Trim()
                if (-not $token -or $token -eq '""' -or $token -eq '0') { continue }
                $imageToken = $token -replace '^autocheck\s+',''
                Add-AutorunEntry "$Path\$Name" $token $token (Resolve-AutorunImage $imageToken $PreferSystem32 $Wow)
            }
        }
    }
    function Read-AutorunClsids([string]$Path, [bool]$Wow = $false) {
        foreach ($sub in Get-AutorunSubkeys $Path) {
            $default = [string](Get-AutorunValue "$Path\$sub")
            $name = $sub
            $clsid = ''
            if ($sub.StartsWith('{')) {
                $clsid = $sub
                if ($default -and -not $default.StartsWith('{')) { $name = $default }
            } elseif ($default.StartsWith('{')) { $clsid = $default }
            else { $clsid = [string](Get-AutorunValue "$Path\$sub" 'CLSID') }
            $classBase = if ($Wow -and $category -eq 'Internet Explorer') { 'HKLM\SOFTWARE\Wow6432Node\Classes\CLSID' } else { 'HKLM\SOFTWARE\Classes\CLSID' }
            $friendly = Get-AutorunValue "$classBase\$clsid"
            if (-not $friendly) { $friendly = Get-AutorunValue "HKCU\Software\Classes\CLSID\$clsid" }
            if ($sub.StartsWith('{')) {
                if ($category -eq 'Explorer' -and $default -and -not $default.StartsWith('{')) { $name = $default }
                elseif ($friendly) { $name = $friendly }
                else {
                    $image = Resolve-AutorunClsid $clsid $Wow
                    if ($image -and [IO.File]::Exists($image)) { $name = [Diagnostics.FileVersionInfo]::GetVersionInfo($image).FileDescription }
                    if (-not $name) { $name = $sub }
                }
            }
            $name = $name.Trim()
            $image = Resolve-AutorunClsid $clsid $Wow
            if ($image) { Add-AutorunEntry $Path $name (Resolve-AutorunClsid $clsid $Wow $true) $image }
        }
    }
    function Read-AutorunSubkeyValue([string]$Path, [string]$Value, [string]$Display = '', [bool]$Wow = $false) {
        foreach ($sub in Get-AutorunSubkeys $Path) {
            $val = Get-AutorunValue "$Path\$sub" $Value
            if ($val -isnot [string] -or -not $val.Trim()) { continue }
            $name = if ($Display) { Get-AutorunValue "$Path\$sub" $Display } else { $null }
            if (-not $name) { $name = $sub }
            if ($category -eq 'Winsock Providers') { $name = Resolve-AutorunResource $name }
            Add-AutorunEntry $Path $name $val.Trim() (Resolve-AutorunImage $val $true ($Wow -and $category -ne 'Winsock Providers'))
        }
    }
    function Read-AutorunStartup([string]$Directory) {
        if (-not $Directory -or -not [IO.Directory]::Exists($Directory)) { return }
        $shell = $null
        try {
            foreach ($file in Get-ChildItem -LiteralPath $Directory -File -Force -ErrorAction Stop) {
                if ($file.Name -eq 'desktop.ini') { continue }
                $image = $file.FullName
                $launch = $image
                if ($file.Extension -eq '.lnk') {
                    if (-not $shell) { $shell = New-Object -ComObject WScript.Shell }
                    $link = $shell.CreateShortcut($file.FullName)
                    try {
                        if ($link.TargetPath) {
                            $image = Expand-AutorunEnvironment $link.TargetPath
                        }
                    } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link) }
                }
                Add-AutorunEntry $Directory $file.Name $launch $image
            }
        } finally { if ($shell) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) } }
    }
    function Read-AutorunTasks($Folder) {
        foreach ($task in $Folder.GetTasks(1)) {
            try {
                foreach ($action in $task.Definition.Actions) {
                    if ($action.Type -eq 0) {
                        $launch = ([string]$action.Path).Trim('"')
                        if ($launch -notmatch '(?i)(^|\\)rundll32(\.exe)?$') { $launch = Resolve-AutorunImage $launch }
                        if ($action.Arguments) { $launch += ' ' + $action.Arguments }
                        $imageCommand = [string]$action.Path
                        if ($imageCommand -match '(?i)(^|\\)rundll32(\.exe)?$' -and $action.Arguments) { $imageCommand = ([string]$action.Arguments) -replace '^(?:/[a-z]+\s+)+','' }
                        $description = [string]$task.Definition.RegistrationInfo.Description
                        Add-AutorunEntry 'Task Scheduler' $task.Path $launch (Resolve-AutorunImage $imageCommand) $task.Enabled $description
                    } elseif ($action.Type -eq 5) {
                        $image = Resolve-AutorunClsid $action.ClassId
                        $launch = Resolve-AutorunClsid $action.ClassId $false $true
                        if ($action.Data) { $launch += ' ' + $action.Data }
                        if ($image) { Add-AutorunEntry 'Task Scheduler' $task.Path $launch $image $task.Enabled }
                    }
                }
            } catch { Add-ScanError $task.Path $_.Exception.Message }
            finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($task) }
        }
        foreach ($sub in $Folder.GetFolders(0)) {
            try { Read-AutorunTasks $sub }
            catch { Add-ScanError $sub.Path $_.Exception.Message }
            finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sub) }
        }
    }
    function Read-AutorunCategory([bool]$System) {
        $cv = 'Microsoft\Windows\CurrentVersion'
        $nt = 'Microsoft\Windows NT\CurrentVersion'
        $sm = 'HKLM\System\CurrentControlSet\Control\Session Manager'
        $control = 'HKLM\SYSTEM\CurrentControlSet\Control'
        switch ($category) {
            'Logon' {
                if ($System) {
                    Read-AutorunDelimited 'HKLM\System\CurrentControlSet\Control\Terminal Server\Wds\rdpwd' 'StartupPrograms' ' '
                    foreach ($path in @("HKLM\SOFTWARE\$cv\Run","HKLM\SOFTWARE\$cv\RunOnce","HKLM\SOFTWARE\$cv\Policies\Explorer\Run","HKLM\SOFTWARE\Wow6432Node\$cv\Run","HKLM\SOFTWARE\Wow6432Node\$cv\RunOnce")) {
                        Read-AutorunValues $path $false ($path -match 'Wow6432Node')
                    }
                    Read-AutorunDelimited "HKLM\SOFTWARE\$nt\Winlogon" 'Shell' ','
                    Read-AutorunDelimited "$control\SafeBoot" 'AlternateShell'
                    Read-AutorunDelimited "HKLM\Software\$nt\Winlogon" 'UserInit' ','
                    Read-AutorunDelimited "HKLM\Software\$nt\Winlogon" 'VmApplet'
                    foreach ($wow in @($false,$true)) {
                        $base = if ($wow) { 'HKLM\SOFTWARE\Wow6432Node' } else { 'HKLM\SOFTWARE' }
                        $path = "$base\Microsoft\Active Setup\Installed Components"
                        foreach ($sub in Get-AutorunSubkeys $path) {
                            $stub = Get-AutorunValue "$path\$sub" 'StubPath'
                            $component = Get-AutorunValue "$path\$sub" 'ShellComponent'
                            if ($component) { $stub = $component }
                            if ($stub -is [string] -and $stub.Trim()) {
                                $stub = Expand-AutorunEnvironment $stub
                                $name = Get-AutorunValue "$path\$sub"
                                if (-not $name) { $name = 'n/a' }
                                $image = Resolve-AutorunImage $stub $true $wow
                                if ($stub -match '(?i)^"?[^"]*?rundll32\.exe"?\s+(.+)$') {
                                    $stub = Resolve-AutorunImage $Matches[1] $true $wow
                                    $image = Resolve-AutorunImage ($stub -replace '(?i)\\Syswow64\\','\System32\')
                                }
                                Add-AutorunEntry $path $name $stub.Trim() $image
                            }
                        }
                    }
                    Read-AutorunDelimited "HKLM\Software\$nt\Windows" 'IconServiceLib'
                    Read-AutorunStartup ([Environment]::GetFolderPath('CommonStartup'))
                } else {
                    foreach ($sub in @('Run','RunOnce','Policies\Explorer\Run')) { Read-AutorunValues "HKCU\SOFTWARE\$cv\$sub" }
                    Read-AutorunDelimited 'HKCU\Environment' 'UserInitMprLogonScript' '' $false $false
                    $startup = Get-AutorunValue "HKCU\Software\$cv\Explorer\User Shell Folders" 'Startup'
                    if (-not $startup) { $startup = "$profilePath\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
                    Read-AutorunStartup (Expand-AutorunEnvironment $startup)
                }
            }
            'Explorer' {
                if (-not $System) { return }
                Read-AutorunClsids "HKLM\SOFTWARE\$cv\Explorer\ShellServiceObjects"
                Read-AutorunClsids 'HKLM\SOFTWARE\Classes\Protocols\Filter'
                Read-AutorunClsids 'HKLM\SOFTWARE\Classes\Protocols\Handler'
                foreach ($sub in @('*\ShellEx\ContextMenuHandlers','Drive\ShellEx\ContextMenuHandlers','*\ShellEx\PropertySheetHandlers','AllFileSystemObjects\ShellEx\ContextMenuHandlers','AllFileSystemObjects\ShellEx\PropertySheetHandlers','Directory\ShellEx\ContextMenuHandlers','Directory\ShellEx\PropertySheetHandlers','Directory\ShellEx\CopyHookHandlers','Directory\Background\ShellEx\ContextMenuHandlers','Folder\ShellEx\ContextMenuHandlers','Folder\ShellEx\DragDropHandlers','Folder\ShellEx\PropertySheetHandlers')) {
                    Read-AutorunClsids "HKLM\Software\Classes\$sub"
                }
                Read-AutorunClsids "HKLM\Software\$cv\Explorer\ShellIconOverlayIdentifiers"
                Read-AutorunClsids "HKLM\SOFTWARE\Wow6432Node\$cv\Explorer\ShellServiceObjects" $true
                Read-AutorunClsids "HKLM\Software\Wow6432Node\$cv\Explorer\ShellIconOverlayIdentifiers" $true
            }
            'Internet Explorer' {
                if ($System) {
                    foreach ($wow in @($false,$true)) {
                        $base = if ($wow) { 'HKLM\Software\Wow6432Node' } else { 'HKLM\Software' }
                        Read-AutorunClsids "$base\$cv\Explorer\Browser Helper Objects" $wow
                        $path = "$base\Microsoft\Internet Explorer\Extensions"
                        foreach ($sub in Get-AutorunSubkeys $path) {
                            $name = Get-AutorunValue "$path\$sub" 'ButtonText'
                            if (-not $name) { $name = Get-AutorunValue "$path\$sub" 'MenuText' }
                            if (-not $name) { $name = $sub }
                            $launch = Get-AutorunValue "$path\$sub" 'Exec'
                            if ($launch) { $image = Resolve-AutorunImage $launch $false $wow }
                            else { $launch = Get-AutorunValue "$path\$sub" 'ClsidExtension'; $image = Resolve-AutorunClsid $launch $wow }
                            if ($image) {
                                if ($launch -match '^\{') { $launch = Resolve-AutorunClsid $launch $wow $true }
                                Add-AutorunEntry $path $name $launch $image
                            }
                        }
                    }
                } else {
                    $path = 'HKCU\Software\Microsoft\Internet Explorer\UrlSearchHooks'
                    $key = Open-AutorunKey $path
                    if ($key) {
                        try {
                            foreach ($name in $key.GetValueNames()) {
                                if (-not $name.StartsWith('{')) { continue }
                                $image = Resolve-AutorunClsid $name
                                if (-not $image) { $image = Resolve-AutorunClsid $name $true }
                                $friendly = Get-AutorunValue "HKLM\SOFTWARE\Classes\CLSID\$name"
                                $entryName = if ($friendly) { $friendly } else { $name }
                                Add-AutorunEntry $path $entryName $image $image
                            }
                        } finally { $key.Dispose() }
                    }
                }
            }
            'Scheduled Tasks' {
                if (-not $System) { return }
                $scheduler = New-Object -ComObject Schedule.Service
                try {
                    $scheduler.Connect()
                    $folder = $scheduler.GetFolder('\')
                    try { Read-AutorunTasks $folder }
                    finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($folder) }
                } finally { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($scheduler) }
            }
            { $_ -in 'Services','Drivers' } {
                if (-not $System) { return }
                $drivers = $category -eq 'Drivers'
                $path = 'HKLM\System\CurrentControlSet\Services'
                foreach ($name in Get-AutorunSubkeys $path) {
                    try {
                        $type = Get-AutorunValue "$path\$name" 'Type'
                        $start = Get-AutorunValue "$path\$name" 'Start'
                        if ($null -eq $type -or $null -eq $start) { continue }
                        if ($drivers) { if ($type -notin 1,2) { continue } }
                        elseif (-not ($type -band 0xf0)) { continue }
                        $launch = (Expand-AutorunEnvironment ([string](Get-AutorunValue "$path\$name" 'ImagePath'))).Trim()
                        $image = ''
                        if ($drivers) {
                            if (-not $launch) {
                                $default = "$system32\Drivers\$name.sys"
                                if ([IO.File]::Exists($default)) { $image = $default; $launch = $default }
                            } else {
                                $normalized = (Expand-AutorunEnvironment $launch) -replace '^"([^"]+)".*','$1'
                                $normalized = $normalized -replace '^\\\?\?\\',''
                                $normalized = $normalized -replace '^\\?SystemRoot\\',"$env:WINDIR\"
                                $normalized = [regex]::Replace($normalized,'(?i)^\\?(system32\\)',[Text.RegularExpressions.MatchEvaluator]{param($m) "$env:WINDIR\" + $m.Groups[1].Value})
                                $image = Resolve-AutorunImage $normalized
                            }
                        } else {
                            if (-not $launch) { continue }
                            $dll = Get-AutorunValue "$path\$name\Parameters" 'ServiceDll'
                            if (-not $dll) { $dll = Get-AutorunValue "$path\$name" 'ServiceDll' }
                            if ($dll) { $image = Resolve-AutorunImage $dll }
                            if (-not $image) { $image = Resolve-AutorunImage $launch }
                        }
                        if (-not $image -and -not $launch) { continue }
                        $desc = Resolve-AutorunResource ([string](Get-AutorunValue "$path\$name" 'Description'))
                        $rawDisplay = [string](Get-AutorunValue "$path\$name" 'DisplayName')
                        $display = Resolve-AutorunResource $rawDisplay
                        if (-not $display) { $display = $name }
                        if ($display -eq $name) { $display = $name }
                        if ($display -match '^@[^,]+,-\d+$') { $display = $name }
                        if ($desc -match '^@[^,]+,-\d+$') { $desc = '' }
                        if ($desc) { $desc = $display + ': ' + $desc } else { $desc = $display + ': ' }
                        $controller = [System.ServiceProcess.ServiceController]::new($name)
                        try { $null = $controller.get_StartType() }
                        catch [System.InvalidOperationException] {
                            Add-ScanError "$path\$name (SCM configuration)" $_.Exception.Message
                            $desc = ''
                        } finally { $controller.Dispose() }
                        if ($drivers) { $launch = $image }
                        Add-AutorunEntry $path $name $launch $image ($start -ne 4) $desc
                    } catch { Add-ScanError "$path\$name" $_.Exception.Message }
                }
                if ($drivers) { Read-AutorunValues "HKLM\SOFTWARE\$nt\Font Drivers" $true $false $true }
            }
            'Codecs' {
                if (-not $System) { return }
                foreach ($wow in @($false,$true)) {
                    $base = if ($wow) { 'HKLM\Software\Wow6432Node' } else { 'HKLM\Software' }
                    Read-AutorunValues "$base\$nt\Drivers32" $true $wow $true
                    foreach ($clsid in @('{083863F1-70DE-11d0-BD40-00A0C911CE86}','{AC757296-3522-4E11-9862-C17BE5A1767E}','{7ED96837-96F0-4812-B211-F13C24117ED3}')) {
                        $path = "$base\Classes\CLSID\$clsid\Instance"
                        foreach ($sub in Get-AutorunSubkeys $path) {
                            $target = Get-AutorunValue "$path\$sub" 'CLSID'
                            if (-not $target) { $target = $sub }
                            $name = Get-AutorunValue "$path\$sub" 'FriendlyName'
                            if (-not $name -or $clsid -ne '{083863F1-70DE-11d0-BD40-00A0C911CE86}') { $name = $sub }
                            if ($clsid -eq '{083863F1-70DE-11d0-BD40-00A0C911CE86}') {
                                $friendly = Get-AutorunValue "$base\Classes\CLSID\$target"
                                if ($friendly) { $name = $friendly }
                            }
                            $image = Resolve-AutorunClsid $target $wow
                            $launch = Resolve-AutorunClsid $target $wow $true
                            if ($wow -and $clsid -eq '{083863F1-70DE-11d0-BD40-00A0C911CE86}') {
                                $image = $image -replace '(?i)\\Syswow64\\','\SysWOW64\'
                                $launch = $image
                            }
                            if ($image) { Add-AutorunEntry $path $name $launch $image }
                        }
                    }
                }
            }
            'Boot Execute' {
                if ($System) { foreach ($value in @('BootExecute','SetupExecute','Execute','S0InitialCommand')) { Read-AutorunDelimited $sm $value } }
            }
            'Image Hijacks' {
                if (-not $System) { return }
                Read-AutorunSubkeyValue "HKLM\SOFTWARE\$nt\Image File Execution Options" 'Debugger'
                Read-AutorunSubkeyValue "HKLM\SOFTWARE\Wow6432Node\$nt\Image File Execution Options" 'Debugger' '' $true
                $path = 'HKLM\SOFTWARE\Classes\Htmlfile\Shell\Open\Command'
                $val = Get-AutorunValue $path
                if ($val -is [string] -and $val.Trim()) {
                    $image = Resolve-AutorunImage $val $false
                    Add-AutorunEntry "$path\(Default)" $image $val.Trim() $image
                }
            }
            'AppInit' {
                if (-not $System) { return }
                Read-AutorunDelimited "HKLM\SOFTWARE\$nt\Windows" 'AppInit_DLLs' ','
                Read-AutorunValues "$sm\AppCertDlls" $true $false $true
                Read-AutorunDelimited "HKLM\SOFTWARE\Wow6432Node\$nt\Windows" 'AppInit_DLLs' ',' $true
            }
            'Known DLLs' {
                if (-not $System) { return }
                $path = "$sm\KnownDlls"
                $key = Open-AutorunKey $path
                if ($key) {
                    try {
                        foreach ($name in $key.GetValueNames()) {
                            if (-not $name -or $name -in 'DllDirectory','DllDirectory32') { continue }
                            $dll = $key.GetValue($name,$null,'DoNotExpandEnvironmentNames')
                            if ($dll -isnot [string] -or -not $dll.Trim()) { continue }
                            Add-AutorunEntry $path $name "$env:WINDIR\system32\$($dll.Trim())" "$env:WINDIR\system32\$($dll.Trim())"
                            if ([Environment]::Is64BitOperatingSystem) { Add-AutorunEntry $path $name "$syswow64\$($dll.Trim())" "$syswow64\$($dll.Trim())" }
                        }
                    } finally { $key.Dispose() }
                }
            }
            'Winlogon' {
                if ($System) {
                    Read-AutorunDelimited 'HKLM\SYSTEM\Setup' 'CmdLine'
                    Read-AutorunDelimited "HKLM\SOFTWARE\$nt\Winlogon" 'Taskman'
                    Read-AutorunDelimited "$control\BootVerificationProgram" 'ImagePath'
                    foreach ($sub in @('Credential Providers','Credential Provider Filters','PLAP Providers')) { Read-AutorunClsids "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\$sub" }
                    $path = "HKLM\SOFTWARE\$nt\Winlogon\GpExtensions"
                    foreach ($sub in Get-AutorunSubkeys $path) {
                        $dll = Get-AutorunValue "$path\$sub" 'DllName'
                        if ($dll -isnot [string] -or -not $dll.Trim()) { continue }
                        $name = Get-AutorunValue "$path\$sub" 'DisplayName'
                        if (-not $name) { $name = Get-AutorunValue "$path\$sub" }
                        if (-not $name) { $name = $sub }
                        $name = Resolve-AutorunResource $name
                        Add-AutorunEntry $path $name (Expand-AutorunEnvironment $dll.Trim()) (Resolve-AutorunImage $dll)
                    }
                } else {
                    Read-AutorunDelimited 'HKCU\SOFTWARE\Policies\Microsoft\Windows\Control Panel\Desktop' 'Scrnsave.exe'
                    Read-AutorunDelimited 'HKCU\Control Panel\Desktop' 'Scrnsave.exe'
                }
            }
            'Winsock Providers' {
                if (-not $System) { return }
                foreach ($suffix in @('','64')) {
                    $wow = $suffix -eq ''
                    $path = "HKLM\System\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries$suffix"
                    foreach ($sub in Get-AutorunSubkeys $path) {
                        $bytes = Get-AutorunValue "$path\$sub" 'PackedCatalogItem'
                        if ($bytes -isnot [byte[]] -or $bytes.Length -lt 260) { continue }
                        $dll = [Text.Encoding]::Default.GetString($bytes,0,260).Split([char]0)[0]
                        $name = $sub
                        if ($bytes.Length -ge 380) {
                            $count = [Math]::Min(510,($bytes.Length-376) -band -2)
                            $display = [Text.Encoding]::Unicode.GetString($bytes,376,$count).Split([char]0)[0]
                            if ($display) { $name = $display }
                        }
                        $name = Resolve-AutorunResource $name
                        if ($dll) { Add-AutorunEntry $path $name $dll (Resolve-AutorunImage $dll $true $false) }
                    }
                    $path = "HKLM\System\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries$suffix"
                    Read-AutorunSubkeyValue $path 'LibraryPath' 'DisplayString' $wow
                }
            }
            'Print Monitors' {
                if (-not $System) { return }
                foreach ($sub in @('Monitors','Providers')) {
                    $path = "HKLM\System\CurrentControlSet\Control\Print\$sub"
                    foreach ($name in Get-AutorunSubkeys $path) {
                        $dll = Get-AutorunValue "$path\$name" 'Driver'
                        if ($null -eq $dll) { $dll = Get-AutorunValue "$path\$name" 'Name' }
                        $display = Get-AutorunValue "$path\$name" 'DisplayName'
                        if (-not $display) { $display = $name }
                        if ($dll -is [string] -and $dll.Trim()) { Add-AutorunEntry $path $display $dll.Trim() (Resolve-AutorunImage $dll) }
                    }
                }
            }
            'LSA Providers' {
                if (-not $System) { return }
                Read-AutorunDelimited "$control\SecurityProviders" 'SecurityProviders' ','
                foreach ($name in @('Authentication Packages','Notification Packages','Security Packages')) { Read-AutorunDelimited "$control\Lsa" $name }
                Read-AutorunDelimited "$control\Lsa\OSConfig" 'Security Packages'
            }
            'Network Providers' {
                if (-not $System) { return }
                $path = "$control\NetworkProvider\Order"
                foreach ($provider in ([string](Get-AutorunValue $path 'ProviderOrder')).Split(',')) {
                    if (-not $provider.Trim()) { continue }
                    $sub = "HKLM\SYSTEM\CurrentControlSet\Services\$($provider.Trim())\networkprovider"
                    $dll = Get-AutorunValue $sub 'ProviderPath'
                    $name = $provider.Trim()
                    $description = [string](Get-AutorunValue $sub 'Name')
                    if ($dll -is [string] -and $dll.Trim()) { Add-AutorunEntry $path $name $dll.Trim() (Resolve-AutorunImage $dll) $true $description }
                }
            }
            'WMI' {
                if (-not $System) { return }
                foreach ($class in @('CommandLineEventConsumer','ActiveScriptEventConsumer')) {
                    try {
                        foreach ($consumer in Get-CimInstance -Namespace root\subscription -ClassName $class -ErrorAction Stop) {
                            $command = if ($class -eq 'CommandLineEventConsumer') { $consumer.CommandLineTemplate } else { $consumer.ScriptFileName }
                            if ($consumer.Name -or $command) { Add-AutorunEntry 'WMI' $consumer.Name $command (Resolve-AutorunImage $command) }
                        }
                    } catch { Add-ScanError "root\subscription\$class" $_.Exception.Message }
                }
            }
            'Office' {
                $bases = if ($System) { @('HKLM\Software','HKLM\Software\Wow6432Node') } else { @('HKCU\Software') }
                foreach ($base in $bases) {
                    $wow = $base -match 'Wow6432Node'
                    foreach ($app in @('Word','Excel','Outlook','PowerPoint','Access','OneNote','Visio')) {
                        $path = "$base\Microsoft\Office\$app\Addins"
                        foreach ($progId in Get-AutorunSubkeys $path) {
                            $classBase = if ($wow) { 'HKLM\Software\Wow6432Node\Classes' } else { 'HKLM\Software\Classes' }
                            $clsid = Get-AutorunValue "HKCU\Software\Classes\$progId\CLSID"
                            if (-not $clsid) { $clsid = Get-AutorunValue "$classBase\$progId\CLSID" }
                            $image = Resolve-AutorunClsid $clsid $wow
                            if ($image) { Add-AutorunEntry $path $progId $image $image }
                        }
                    }
                }
            }
            'Packaged Apps' {
                if ($System) { return }
                $path = 'HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
                $packages = if ($context.Sid -eq $currentSid) { @(Get-AppxPackage -ErrorAction Stop) } else { @(Get-AppxPackage -User $context.Sid -ErrorAction Stop) }
                foreach ($family in Get-AutorunSubkeys $path) {
                    $package = $packages | Where-Object PackageFamilyName -eq $family | Select-Object -First 1
                    $manifest = $null
                    if ($package -and $package.InstallLocation) {
                        $settings = [Xml.XmlReaderSettings]::new()
                        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
                        $settings.XmlResolver = $null
                        $reader = [Xml.XmlReader]::Create((Join-Path $package.InstallLocation 'AppxManifest.xml'),$settings)
                        try {
                            $manifest = [Xml.XmlDocument]::new()
                            $manifest.XmlResolver = $null
                            $manifest.Load($reader)
                        } finally { $reader.Dispose() }
                    }
                    foreach ($task in Get-AutorunSubkeys "$path\$family") {
                        $state = Get-AutorunValue "$path\$family\$task" 'State'
                        if ($null -eq $state) { continue }
                        $image = ''
                        $name = "$family\$task"
                        if ($manifest) {
                            foreach ($extension in $manifest.SelectNodes('//*[local-name()="Extension" and @Category="windows.startupTask"]')) {
                                $startup = $extension.SelectSingleNode('*[local-name()="StartupTask"]')
                                if (-not $startup -or $startup.GetAttribute('TaskId') -ne $task) { continue }
                                $executable = $extension.GetAttribute('Executable')
                                if (-not $executable) {
                                    $application = $extension.SelectSingleNode('ancestor::*[local-name()="Application"]')
                                    if ($application) { $executable = $application.GetAttribute('Executable') }
                                }
                                if ($executable) { $image = Join-Path $package.InstallLocation $executable }
                                $name = $startup.GetAttribute('DisplayName')
                                if ($name.StartsWith('ms-resource:')) {
                                    $resource = $name.Substring(12)
                                    $uri = if ($resource.StartsWith('//')) { "ms-resource:$resource" } else { "ms-resource://$($package.Name)/resources/$($resource.TrimStart('/'))" }
                                    $name = Resolve-AutorunResource "@{$($package.PackageFullName)?$uri}"
                                }
                                if (-not $name) { $name = "$family\$task" }
                                break
                            }
                        }
                        if (-not $image) { Add-ScanError "$path\$family\$task" 'Startup task executable could not be resolved from its package manifest.' }
                        $launch = $path.Substring(5) + "\$family\$task"
                        Add-AutorunEntry $path $name $launch $image ($state -in 2,4) "Startup Task: $task"
                    }
                }
            }
            default { throw "Unknown autoruns category: $category" }
        }
    }
    try {
        foreach ($category in $Categories) {
            try { Read-AutorunCategory $true }
            catch { Add-ScanError $category $_.Exception.Message }
        }
        $userRoot.Dispose()
        $userRoot = $null
        $profiles = [System.Collections.Generic.List[object]]::new()
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $currentSid = $identity.User.Value; $currentName = $identity.Name }
        finally { $identity.Dispose() }
        $profiles.Add([pscustomobject]@{ Sid = $currentSid; Name = $currentName; Path = $env:USERPROFILE })
        if (-not $CurrentUserOnly) {
            $category = 'Profiles'
            $path = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
            foreach ($sid in Get-AutorunSubkeys $path) {
                if ($sid -eq $currentSid -or $sid -notmatch '^S-1-(5-21|12-1)-' -or $sid.EndsWith('.bak')) { continue }
                $profileDirectory = Get-AutorunValue "$path\$sid" 'ProfileImagePath'
                if (-not $profileDirectory) { continue }
                $name = $sid
                try { $name = ([Security.Principal.SecurityIdentifier]::new($sid)).Translate([Security.Principal.NTAccount]).Value }
                catch { Add-ScanError $sid $_.Exception.Message }
                $profiles.Add([pscustomobject]@{ Sid = $sid; Name = $name; Path = [Environment]::ExpandEnvironmentVariables($profileDirectory) })
            }
        }
        foreach ($context in $profiles) {
            $profile = $context.Name
            $profilePath = $context.Path
            $category = 'Profiles'
            try {
                $userRoot = $usersRoot.OpenSubKey($context.Sid)
                if (-not $userRoot) { $userRoot = [EmbeddedAutoruns.Native]::LoadHive("$profilePath\NTUSER.DAT") }
                $classesRoot = $usersRoot.OpenSubKey($context.Sid + '_Classes')
                if (-not $classesRoot) {
                    $classesFile = "$profilePath\AppData\Local\Microsoft\Windows\UsrClass.dat"
                    if ([IO.File]::Exists($classesFile)) {
                        try { $classesRoot = [EmbeddedAutoruns.Native]::LoadHive($classesFile) }
                        catch { Add-ScanError $classesFile $_.Exception.Message }
                    }
                }
                foreach ($category in $Categories) {
                    try { Read-AutorunCategory $false }
                    catch { Add-ScanError $category $_.Exception.Message }
                }
            } catch { Add-ScanError "$profilePath\NTUSER.DAT" $_.Exception.Message }
            finally {
                if ($classesRoot) { $classesRoot.Dispose(); $classesRoot = $null }
                if ($userRoot) { $userRoot.Dispose(); $userRoot = $null }
            }
        }
    } finally { $machine.Dispose(); $usersRoot.Dispose() }
    [pscustomobject]@{ Entries = $rows.ToArray(); Errors = $scanErrors.ToArray() }
}

$ErrorActionPreference = 'Continue'
Write-Host "Windows Collector starting on $($env:COMPUTERNAME)..."
if (-not $ReturnObject) {
    Write-Host "Output directory: $OutputDir"
}
$snapshot = & {
$systemUUID = Get-WmiObject -Class Win32_ComputerSystemProduct | Select-Object -ExpandProperty UUID
#write-host 'compinfo'
$computerInfo = Get-ComputerInfo | Select-Object -Property CsName, CsDNSHostName, CsDomain, CsManufacturer, CsModel, CsPartOfDomain, @{Name='CsPCSystemType'; Expression={$_.CsPCSystemType.ToString()}}, OsName, @{Name='OsType'; Expression={$_.OsType.ToString()}}, OsVersion, OsSystemDrive, OsLastBootUpTime
#write-host $computerInfo
$diskVolumes = Get-Volume | Select-Object -Property UniqueId, DriveLetter, DriveType, Size, FileSystemLabel, FileSystem
$netAdapters1 = Get-NetAdapter -IncludeHidden | Select-Object -Property MacAddress, Status, PhysicalMediaType, InterfaceIndex, Name, InterfaceDescription
$dnsSettings = Get-DnsClient | Select-Object -Property InterfaceIndex, ConnectionSpecificSuffix, ConnectionSpecificSuffixSearchList, RegisterThisConnectionsAddress
$netAdapters = New-Object System.Collections.ArrayList
foreach($netAdapter in $netAdapters1) {
    $connectionSpecificSuffix = $dnsSettings | Where-Object {$_.InterfaceIndex -eq $netAdapter.InterfaceIndex} | Select-Object -ExpandProperty ConnectionSpecificSuffix
    if ($null -eq $connectionSpecificSuffix)
    {
        $connectionSpecificSuffix = ""
    } else {
        $connectionSpecificSuffix = $connectionSpecificSuffix.ToString()
    }
    $registerThisConnectionsAddress = $dnsSettings | Where-Object {$_.InterfaceIndex -eq $netAdapter.InterfaceIndex} | Select-Object -ExpandProperty RegisterThisConnectionsAddress | Where-Object {$_ -eq $true}
    if ($null -eq $registerThisConnectionsAddress -or "" -eq $registerThisConnectionsAddress) {
        $registerThisConnectionsAddress = $false
    } else {
        $registerThisConnectionsAddress = [System.Convert]::ToBoolean($registerThisConnectionsAddress)
    }
    $null = $netAdapters.Add(
        [PSCustomObject]@{
            MacAddress = $netAdapter.MacAddress
            Status = $netAdapter.Status
            PhysicalMediaType = $netAdapter.PhysicalMediaType
            InterfaceIndex = $netAdapter.InterfaceIndex
            Name = $netAdapter.Name
            InterfaceDescription = $netAdapter.InterfaceDescription
            ConnectionSpecificSuffix = $connectionSpecificSuffix
            RegisterThisConnectionsAddress = $registerThisConnectionsAddress
        }
    )
}
$dnsSearchSuffixes = New-Object System.Collections.ArrayList
foreach ($dnsSetting in $dnsSettings) {
    foreach ($SuffixSearch in $dnsSetting.ConnectionSpecificSuffixSearchList) {
        $null = $dnsSearchSuffixes.Add(
            [PSCustomObject]@{
                InterfaceIndex = $dnsSetting.InterfaceIndex
                SuffixSearch = $cSuffixSearch
            }
        )
    }
}
$dnsServers1 = Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -Property InterfaceIndex, ServerAddresses
$dnsServers = New-Object System.Collections.ArrayList
foreach ($dnsServer in $dnsServers1) {
    foreach ($serverAddress in $dnsServer.ServerAddresses) {
        $null = $dnsServers.Add(
            [PSCustomObject]@{
                InterfaceIndex = $dnsServer.InterfaceIndex
                ServerAddress = $serverAddress
            }
        )
    }
}
$ipAddresses = Get-NetIPAddress | Select-Object -Property InterfaceIndex, IPAddress, PrefixLength, @{Name='AddressFamily'; Expression={$_.AddressFamily.ToString()}},  @{Name='Type'; Expression={$_.Type.ToString()}}, SkipAsSource, @{Name='ValidLifetimeTicks'; Expression={$_.ValidLifetime.Ticks}}
$arpCache = Get-NetNeighbor | Select-Object -Property InterfaceIndex, IPAddress, LinkLayerAddress, @{Name='State'; Expression={$_.State.ToString()}}
$routes = Get-NetRoute | Select-Object -Property InterfaceIndex, @{Name='Protocol'; Expression={$_.Protocol.ToString()}}, @{Name='AddressFamily'; Expression={$_.AddressFamily.Value}}, DestinationPrefix, NextHop, RouteMetric
$tcpConnections = Get-NetTCPConnection | Select-Object -Property LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, CreationTime, @{Name='State'; Expression={$_.State.ToString()}}
$udpConnections = Get-NetUDPEndpoint | Select-Object -Property LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, CreationTime
$processInfos = Get-Process -IncludeUserName
$parentProcesses = Get-WmiObject -Class Win32_Process | Select-Object ProcessId, ParentProcessId, CommandLine
$processes = New-Object System.Collections.ArrayList
foreach ($process in $processInfos) {
    #write-host ($process | ConvertTo-Json -Depth 2)
    $processInfo = [PSCustomObject]@{
        ProcessName = $process.Name
        UserName = $process.UserName
        CreationDate = $process.StartTime
        #ParentProcessId = $process.Parent.Id
        ProcessId = $process.Id
        ParentProcessId = ($parentProcesses | Where-Object { $_.ProcessId -eq $process.Id }).ParentProcessId
        CommandLine = ($parentProcesses | Where-Object { $_.ProcessId -eq $process.Id }).CommandLine
        ExecutablePath = $process.Path
    }
    $processes.Add($processInfo) | Out-Null
}

$users = Get-LocalUser | Select-Object -Property Name, Enabled, LastLogon, PasswordLastSet, @{Name='PrincipalSource'; Expression={$_.PrincipalSource.Value}}, @{Name='SID'; Expression={$_.SID.Value}}
$groups = Get-LocalGroup | Select-Object -Property Name, @{Name='SID'; Expression={$_.SID.Value}}
$members = New-Object System.Collections.ArrayList
foreach ($group in $groups) {
    $membersInGroup = $group | Get-LocalGroupMember | Select-Object -Property @{Name='SID'; Expression={$_.SID.Value}}
    foreach ($member in $membersInGroup) {
        $null = $members.Add(
            [PSCustomObject]@{
                UserSID = $member.SID
                GroupSID = $group.SID
            }
        )
    }
}
$shares = Get-SmbShare | Select-Object -Property Name, Path, ScopeName

# ---- AV / EDR / Security Product Status ----
$securityProducts = New-Object System.Collections.ArrayList
# Windows Security Center (WMI) - works on workstations; may not exist on Server Core
try {
    $avProducts = Get-WmiObject -Namespace 'root\SecurityCenter2' -Class AntiVirusProduct -ErrorAction Stop
    foreach ($av in $avProducts) {
        $stateHex = '{0:X6}' -f $av.productState
        # Byte 1 (bits 12-15): product type; Byte 2 (bits 8-11): enabled/disabled; Byte 3 (bits 4-7): definitions status
        $enabledByte = [int]"0x$($stateHex.Substring(2,2))"
        $defsByte    = [int]"0x$($stateHex.Substring(4,2))"
        $null = $securityProducts.Add([PSCustomObject]@{
            Type            = 'AntiVirus'
            DisplayName     = $av.displayName
            InstanceGuid    = $av.instanceGuid
            PathToSignedProductExe = $av.pathToSignedProductExe
            ProductState    = $av.productState
            Enabled         = ($enabledByte -band 0x10) -ne 0
            DefinitionsUpToDate = ($defsByte -eq 0x00)
        })
    }
} catch {}
try {
    $fwProducts = Get-WmiObject -Namespace 'root\SecurityCenter2' -Class FirewallProduct -ErrorAction Stop
    foreach ($fw in $fwProducts) {
        $null = $securityProducts.Add([PSCustomObject]@{
            Type         = 'Firewall'
            DisplayName  = $fw.displayName
            InstanceGuid = $fw.instanceGuid
            PathToSignedProductExe = $fw.pathToSignedProductExe
            ProductState = $fw.productState
        })
    }
} catch {}
try {
    $asProducts = Get-WmiObject -Namespace 'root\SecurityCenter2' -Class AntiSpywareProduct -ErrorAction Stop
    foreach ($as in $asProducts) {
        $null = $securityProducts.Add([PSCustomObject]@{
            Type         = 'AntiSpyware'
            DisplayName  = $as.displayName
            InstanceGuid = $as.instanceGuid
            PathToSignedProductExe = $as.pathToSignedProductExe
            ProductState = $as.productState
        })
    }
} catch {}
# Windows Defender status (works on both workstation and server)
$defenderStatus = $null
try {
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    $defenderStatus = [PSCustomObject]@{
        AMServiceEnabled              = $mpStatus.AMServiceEnabled
        AntispywareEnabled            = $mpStatus.AntispywareEnabled
        AntivirusEnabled              = $mpStatus.AntivirusEnabled
        BehaviorMonitorEnabled        = $mpStatus.BehaviorMonitorEnabled
        IoavProtectionEnabled         = $mpStatus.IoavProtectionEnabled
        NISEnabled                    = $mpStatus.NISEnabled
        OnAccessProtectionEnabled     = $mpStatus.OnAccessProtectionEnabled
        RealTimeProtectionEnabled     = $mpStatus.RealTimeProtectionEnabled
        AntivirusSignatureLastUpdated = $mpStatus.AntivirusSignatureLastUpdated
        AntivirusSignatureVersion     = $mpStatus.AntivirusSignatureVersion
        FullScanAge                   = $mpStatus.FullScanAge
        QuickScanAge                  = $mpStatus.QuickScanAge
        TamperProtectionSource        = $(try { $mpStatus.TamperProtectionSource } catch { $null })
        AMRunningMode                 = $(try { $mpStatus.AMRunningMode } catch { $null })
    }
} catch {}
# Detect common EDR services
$edrServiceNames = @(
    'CrowdStrike*', 'CSFalcon*',           # CrowdStrike
    'CarbonBlack*', 'CbDefense*', 'cb',    # Carbon Black
    'SentinelAgent*', 'SentinelOne*',       # SentinelOne
    'Tanium*',                              # Tanium
    'Cylance*',                             # Cylance
    'McAfee*', 'masvc', 'macmnsvc',         # McAfee
    'Symantec*', 'SepMaster*', 'ccSvcHst',  # Symantec/Broadcom
    'YOURSERVICENAME'                       # Placeholder
)
$edrServices = New-Object System.Collections.ArrayList
foreach ($pattern in $edrServiceNames) {
    try {
        $svcs = Get-Service -Name $pattern -ErrorAction SilentlyContinue
        foreach ($svc in $svcs) {
            $null = $edrServices.Add([PSCustomObject]@{
                ServiceName = $svc.Name
                DisplayName = $svc.DisplayName
                Status      = $svc.Status.ToString()
                StartType   = $svc.StartType.ToString()
            })
        }
    } catch {}
}

# ---- Firewall Rules ----
$firewallProfiles = $null
try {
    $firewallProfiles = Get-NetFirewallProfile | Select-Object -Property Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogFileName, LogMaxSizeKilobytes, LogAllowed, LogBlocked
} catch {}
$firewallRules = $null
try {
    $firewallRules = Get-NetFirewallRule | Where-Object { $_.Enabled -eq 'True' } | Select-Object -Property Name, DisplayName, @{Name='Direction'; Expression={$_.Direction.ToString()}}, @{Name='Action'; Expression={$_.Action.ToString()}}, @{Name='Profile'; Expression={$_.Profile.ToString()}}, Enabled, Description
} catch {}

# ---- Logged-in Users / Active Sessions ----
$loggedOnUsers = New-Object System.Collections.ArrayList
# query user / quser gives console, RDP, and other sessions
try {
    $quserOutput = query user 2>&1
    foreach ($line in ($quserOutput | Select-Object -Skip 1)) {
        $lineStr = $line.ToString()
        if ($lineStr -match '^\s*>?\s*(\S+)\s+(\S+)?\s+(\d+)\s+(Active|Disc)\s+([\d+:\.]+)?\s*(.*)$') {
            $null = $loggedOnUsers.Add([PSCustomObject]@{
                UserName    = $Matches[1]
                SessionName = $Matches[2]
                SessionId   = $Matches[3]
                State       = $Matches[4]
                IdleTime    = $Matches[5]
                LogonTime   = $Matches[6].Trim()
            })
        }
    }
} catch {}
# WinRM / PSRemoting sessions
$winrmSessions = $null
try {
    $winrmSessions = Get-WSManInstance -ResourceURI shell -Enumerate -ErrorAction Stop | Select-Object -Property Owner, ClientIP, ShellId, State, ShellRunTime, ShellInactivity
} catch {}
# OpenSSH sessions (sshd processes with connected clients)
$sshSessions = New-Object System.Collections.ArrayList
try {
    $sshdProcesses = $processInfos | Where-Object { $_.Name -eq 'sshd' }
    foreach ($sshd in $sshdProcesses) {
        $sshConn = $tcpConnections | Where-Object { $_.OwningProcess -eq $sshd.Id -and $_.RemoteAddress -ne '0.0.0.0' -and $_.RemoteAddress -ne '::' }
        foreach ($conn in $sshConn) {
            $null = $sshSessions.Add([PSCustomObject]@{
                ProcessId     = $sshd.Id
                UserName      = $sshd.UserName
                RemoteAddress = $conn.RemoteAddress
                RemotePort    = $conn.RemotePort
                State         = $conn.State
            })
        }
    }
} catch {}

# ---- Local Security Policy: Security Options + Audit Policies ----
$securityOptions = $null
$auditPolicies = $null
try {
    $seceditPath = Join-Path $env:TEMP 'secedit_export.inf'
    $seceditDb = Join-Path $env:TEMP 'secedit_export.sdb'
    & secedit /export /cfg $seceditPath /quiet 2>$null
    if (Test-Path $seceditPath) {
        $secPolicy = Get-Content $seceditPath -Raw
        # Parse security options from [Registry Values] and [System Access] and [Privilege Rights]
        $securityOptions = [PSCustomObject]@{
            SystemAccess   = @{}
            RegistryValues = @{}
            PrivilegeRights = @{}
        }
        $currentSection = ''
        foreach ($policyLine in $secPolicy -split "`r?`n") {
            if ($policyLine -match '^\[(.+)\]$') {
                $currentSection = $Matches[1]
                continue
            }
            if ($policyLine -match '^\s*$' -or $policyLine -match '^\s*;') { continue }
            $eqIdx = $policyLine.IndexOf('=')
            if ($eqIdx -gt 0) {
                $key = $policyLine.Substring(0, $eqIdx).Trim()
                $val = $policyLine.Substring($eqIdx + 1).Trim()
                switch ($currentSection) {
                    'System Access'    { $securityOptions.SystemAccess[$key] = $val }
                    'Registry Values'  { $securityOptions.RegistryValues[$key] = $val }
                    'Privilege Rights' { $securityOptions.PrivilegeRights[$key] = $val }
                }
            }
        }
        Remove-Item $seceditPath -Force -ErrorAction SilentlyContinue
        Remove-Item $seceditDb -Force -ErrorAction SilentlyContinue
    }
} catch {}
# Advanced Audit Policies (auditpol)
try {
    $auditPolOutput = & auditpol /get /category:* /r 2>$null
    if ($auditPolOutput) {
        $auditPolicies = $auditPolOutput | ConvertFrom-Csv | Select-Object -Property 'Subcategory', 'Subcategory GUID', 'Inclusion Setting'
    }
} catch {}

# ---- Domain Controller Detection + AD Queries ----
$isDomainController = $false
$domainUsers = $null
$domainServiceAccounts = $null
$domainGroups = $null
$domainComputers = $null
$domainGroupMemberships = $null
$gpos = $null
try {
    $dcCheck = Get-WmiObject -Class Win32_ComputerSystem -Property DomainRole
    # DomainRole: 4 = Backup DC, 5 = Primary DC
    if ($dcCheck.DomainRole -ge 4) {
        $isDomainController = $true
    }
} catch {}
if ($isDomainController) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop

        # Domain Users
        $domainUsers = Get-ADUser -Filter * -Properties Name, SamAccountName, UserPrincipalName, Enabled, LastLogonDate, PasswordLastSet, PasswordNeverExpires, PasswordExpired, LockedOut, WhenCreated, WhenChanged, MemberOf, Description, DistinguishedName |
            Select-Object -Property Name, SamAccountName, UserPrincipalName, Enabled, LastLogonDate, PasswordLastSet, PasswordNeverExpires, PasswordExpired, LockedOut, WhenCreated, WhenChanged, Description, DistinguishedName, @{Name='MemberOf'; Expression={ $_.MemberOf -join ';' }}, @{Name='SID'; Expression={$_.SID.Value}}

        # Managed Service Accounts + Group Managed Service Accounts
        $domainServiceAccounts = New-Object System.Collections.ArrayList
        try {
            $msas = Get-ADServiceAccount -Filter * -Properties Name, SamAccountName, Enabled, WhenCreated, DistinguishedName, @{Name='SID'; Expression={$_.SID.Value}} -ErrorAction SilentlyContinue
            foreach ($msa in $msas) {
                $null = $domainServiceAccounts.Add([PSCustomObject]@{
                    Name              = $msa.Name
                    SamAccountName    = $msa.SamAccountName
                    Enabled           = $msa.Enabled
                    WhenCreated       = $msa.WhenCreated
                    DistinguishedName = $msa.DistinguishedName
                    SID               = $msa.SID.Value
                })
            }
        } catch {}

        # Domain Groups
        $domainGroups = Get-ADGroup -Filter * -Properties Name, SamAccountName, @{Name='GroupScope'; Expression={$_.GroupScope.ToString()}}, @{Name='GroupCategory'; Expression={$_.GroupCategory.ToString()}}, WhenCreated, Description, DistinguishedName, @{Name='SID'; Expression={$_.SID.Value}} |
            Select-Object -Property Name, SamAccountName, GroupScope, GroupCategory, WhenCreated, Description, DistinguishedName, SID

        # Domain Computers
        $domainComputers = Get-ADComputer -Filter * -Properties Name, DNSHostName, Enabled, OperatingSystem, OperatingSystemVersion, LastLogonDate, WhenCreated, IPv4Address, DistinguishedName, @{Name='SID'; Expression={$_.SID.Value}} |
            Select-Object -Property Name, DNSHostName, Enabled, OperatingSystem, OperatingSystemVersion, LastLogonDate, WhenCreated, IPv4Address, DistinguishedName, SID

        # Group Memberships (all groups -> members)
        $domainGroupMemberships = New-Object System.Collections.ArrayList
        $allGroups = Get-ADGroup -Filter * -Properties SamAccountName
        foreach ($adGroup in $allGroups) {
            try {
                $groupMembers = Get-ADGroupMember -Identity $adGroup -ErrorAction SilentlyContinue
                foreach ($gm in $groupMembers) {
                    $null = $domainGroupMemberships.Add([PSCustomObject]@{
                        GroupName          = $adGroup.SamAccountName
                        GroupDN            = $adGroup.DistinguishedName
                        MemberName         = $gm.SamAccountName
                        MemberDN           = $gm.DistinguishedName
                        MemberObjectClass  = $gm.objectClass
                        MemberSID          = $gm.SID.Value
                    })
                }
            } catch {}
        }

        # GPOs
        $gpos = New-Object System.Collections.ArrayList
        try {
            $allGPOs = Get-GPO -All -ErrorAction Stop
            foreach ($gpo in $allGPOs) {
                $gpoReport = $null
                try {
                    $gpoReport = Get-GPOReport -Guid $gpo.Id -ReportType Xml -ErrorAction Stop
                } catch {}
                $null = $gpos.Add([PSCustomObject]@{
                    DisplayName    = $gpo.DisplayName
                    Id             = $gpo.Id.ToString()
                    GpoStatus      = $gpo.GpoStatus.ToString()
                    CreationTime   = $gpo.CreationTime
                    ModificationTime = $gpo.ModificationTime
                    WmiFilter      = $gpo.WmiFilter
                    Description    = $gpo.Description
                    XmlReport      = $gpoReport
                })
            }
        } catch {}
    } catch {}
}

$autoruns = Invoke-EmbeddedAutoruns
$autorunsc_stdout = $autoruns.Entries
$autorunsc_stderr = $autoruns.Errors
$usersDirectory = Split-Path $env:USERPROFILE -Parent
try {
$extensions = @('.exe', '.bat', '.cmd', '.ps1', '.msi', '.jar', '.py', '.sh')
$userExecutables = New-Object System.Collections.ArrayList
$dirStack = New-Object System.Collections.Stack
$dirStack.Push($usersDirectory)
while ($dirStack.Count -gt 0) {
    $dir = $dirStack.Pop()
    try {
        foreach ($item in [System.IO.DirectoryInfo]::new($dir).GetFileSystemInfos()) {
            if ($item -is [System.IO.DirectoryInfo]) {
                # Skip junctions and symlinks to avoid infinite recursion
                if (-not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                    $dirStack.Push($item.FullName)
                }
            } elseif ($item.Extension -in $extensions) {
                $null = $userExecutables.Add([PSCustomObject]@{ FullName = $item.FullName; Length = $item.Length })
            }
        }
    } catch {}
}
} catch {
    #Write-Host "Error getting files"
}

# ---- NTFS MFT File Inventory (WizTree-style fast scan) ----
# Reads the Master File Table directly via FSCTL_ENUM_USN_DATA.
# This enumerates every file record on the volume in seconds rather
# than minutes, because it sequentially scans the MFT instead of
# recursively walking directories through the filesystem API.
#
# The inventory is written directly to a CSV file (not returned in the
# snapshot object) because millions of records would exhaust memory
# during JSON serialization. The CSV is saved alongside the JSON snapshot.
$fileInventoryCount = 0
$fileInventoryErrors = ""
try {
    $mftSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

public class MftScanner
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    private static extern IntPtr CreateFile(
string lpFileName, uint dwDesiredAccess, uint dwShareMode,
IntPtr lpSecurityAttributes, uint dwCreationDisposition,
uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
IntPtr hDevice, uint dwIoControlCode,
ref MFT_ENUM_DATA_V0 lpInBuffer, int nInBufferSize,
IntPtr lpOutBuffer, int nOutBufferSize,
out int lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr hObject);

    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 0x01;
    private const uint FILE_SHARE_WRITE = 0x02;
    private const uint OPEN_EXISTING = 3;
    private const uint FSCTL_ENUM_USN_DATA = 0x000900B3;
    // Mask to extract 48-bit file number from File Reference Number (strip 16-bit sequence)
    private const long FRN_MASK = 0x0000FFFFFFFFFFFF;

    [StructLayout(LayoutKind.Sequential)]
    private struct MFT_ENUM_DATA_V0
    {
public long StartFileReferenceNumber;
public long LowUsn;
public long HighUsn;
    }

    public static int EnumerateVolumeToCsv(string volumeLetter, string csvPath)
    {
// Phase 1: Scan MFT and collect all directory names + file entries
var dirNames = new Dictionary<long, string>();     // masked FRN -> dir name
var dirParents = new Dictionary<long, long>();      // masked FRN -> masked parent FRN
var fileEntries = new List<long[]>();               // [maskedParentFRN, attrs, fnameIdx]
var fileNames = new List<string>();
string volumePath = "\\\\.\\" + volumeLetter + ":";
int fileCount = 0;

// Pre-seed FRN 5 = NTFS root directory (not returned by USN enumeration)
dirNames[5] = volumeLetter + ":";
dirParents[5] = 5; // self-referencing root

IntPtr hVolume = CreateFile(volumePath,
    GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
    IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
if (hVolume == new IntPtr(-1))
    throw new Win32Exception(Marshal.GetLastWin32Error(),
        "Failed to open volume " + volumePath);

try
{
    int bufferSize = 2 * 1024 * 1024; // 2 MB buffer for speed
    IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
    try
    {
        var mftData = new MFT_ENUM_DATA_V0();
        mftData.StartFileReferenceNumber = 0;
        mftData.LowUsn = 0;
        mftData.HighUsn = long.MaxValue;
        int bytesReturned;

        while (DeviceIoControl(hVolume, FSCTL_ENUM_USN_DATA,
            ref mftData, Marshal.SizeOf(mftData),
            buffer, bufferSize, out bytesReturned, IntPtr.Zero))
        {
            int offset = 8; // skip next-USN at start of buffer
            while (offset < bytesReturned)
            {
                int recordLen = Marshal.ReadInt32(buffer, offset);
                if (recordLen == 0) break;

                // USN_RECORD_V2 fields
                long frn = Marshal.ReadInt64(buffer, offset + 8) & FRN_MASK;
                long parentFrn = Marshal.ReadInt64(buffer, offset + 16) & FRN_MASK;
                // USN_RECORD_V2 layout:
                //   +0  RecordLength (4)  +4 MajorVersion (2)  +6 MinorVersion (2)
                //   +8  FileReferenceNumber (8)  +16 ParentFileReferenceNumber (8)
                //  +24  Usn (8)  +32 TimeStamp (8)  +40 Reason (4)  +44 SourceInfo (4)
                //  +48  SecurityId (4)  +52 FileAttributes (4)
                //  +56  FileNameLength (2)  +58 FileNameOffset (2)  +60 FileName (var)
                int attrs = Marshal.ReadInt32(buffer, offset + 52);
                int fnLength = Marshal.ReadInt16(buffer, offset + 56);
                int fnOffset = Marshal.ReadInt16(buffer, offset + 58);
                string fn = Marshal.PtrToStringUni(
                    new IntPtr(buffer.ToInt64() + offset + fnOffset), fnLength / 2);

                if ((attrs & 0x10) != 0) // FILE_ATTRIBUTE_DIRECTORY
                {
                    dirNames[frn] = fn;
                    dirParents[frn] = parentFrn;
                }
                else
                {
                    fileNames.Add(fn);
                    fileEntries.Add(new long[] { parentFrn, attrs, fileNames.Count - 1 });
                }
                offset += recordLen;
            }
            mftData.StartFileReferenceNumber = Marshal.ReadInt64(buffer, 0);
        }
    }
    finally
    {
        Marshal.FreeHGlobal(buffer);
    }
}
finally
{
    CloseHandle(hVolume);
}

// Phase 2: Resolve directory paths and write CSV
// Allowlist: only security-relevant extensions
var allowedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
    ".exe", ".dll", ".sys", ".drv", ".ocx", ".scr", ".cpl", ".com", ".pif",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsh", ".wsf", ".hta", ".sct", ".py", ".sh", ".rb", ".pl",
    ".xml", ".json", ".yml", ".yaml", ".conf", ".cfg", ".ini", ".inf", ".reg",
    ".toml", ".env",
    ".msi", ".msp", ".mst", ".cab",
    ".log", ".evtx", ".etl",
    ".lnk", ".url",
    ".jar", ".class", ".war",
    ".task", ".job",
};
// Directories to skip entirely
var excludedDirNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
    "WinSxS", "servicing", "Installer", "SoftwareDistribution",
    "assembly", "catroot", "catroot2",
};

var pathCache = new Dictionary<long, string>();
string rootPath = volumeLetter + ":";

using (var writer = new StreamWriter(csvPath, false, System.Text.Encoding.UTF8))
{
    writer.WriteLine("FullPath,FileName,FileAttributes,FileSize");
    foreach (var entry in fileEntries)
    {
        long parentFrn = entry[0];
        int attrs = (int)entry[1];
        string fileName = fileNames[(int)entry[2]];

        // Extension allowlist filter
        int dotIdx = fileName.LastIndexOf('.');
        if (dotIdx < 0) continue;
        string ext = fileName.Substring(dotIdx);
        if (!allowedExtensions.Contains(ext)) continue;

        // Resolve full directory path
        string dirPath = ResolveDirPath(parentFrn, dirNames, dirParents, pathCache, rootPath);

        // Exclude known Windows system directories
        bool skip = false;
        foreach (var exDir in excludedDirNames)
        {
            if (dirPath.IndexOf("\\" + exDir + "\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                dirPath.EndsWith("\\" + exDir, StringComparison.OrdinalIgnoreCase))
            {
                skip = true;
                break;
            }
        }
        if (skip) continue;

        string fullPath = dirPath + "\\" + fileName;

        // Get file size via FileInfo (fast for individual lookups, OS caches metadata)
        long fileSize = 0;
        try { fileSize = new FileInfo(fullPath).Length; } catch { }

        // CSV escape
        string csvPath1 = fullPath;
        string csvName = fileName;
        if (csvPath1.Contains(",") || csvPath1.Contains("\"") || csvPath1.Contains("\n"))
            csvPath1 = "\"" + csvPath1.Replace("\"", "\"\"") + "\"";
        if (csvName.Contains(",") || csvName.Contains("\""))
            csvName = "\"" + csvName.Replace("\"", "\"\"") + "\"";

        writer.Write(csvPath1);
        writer.Write(',');
        writer.Write(csvName);
        writer.Write(',');
        writer.Write(attrs);
        writer.Write(',');
        writer.WriteLine(fileSize);
        fileCount++;
    }
}
return fileCount;
    }

    private static string ResolveDirPath(long frn,
Dictionary<long, string> dirNames, Dictionary<long, long> dirParents,
Dictionary<long, string> cache, string rootPath)
    {
if (cache.ContainsKey(frn))
    return cache[frn];

// FRN 5 = NTFS root directory
if (frn == 5)
{
    cache[frn] = rootPath;
    return rootPath;
}

// Walk the parent chain, collecting directory names
var parts = new List<string>();
long current = frn;
int depth = 0;
while (depth < 512)
{
    // Check cache first
    if (cache.ContainsKey(current))
    {
        parts.Add(cache[current]);
        break;
    }
    // Root directory
    if (current == 5)
    {
        parts.Add(rootPath);
        break;
    }
    // Look up this directory's name
    string name;
    if (!dirNames.TryGetValue(current, out name))
    {
        // Unknown FRN -- probably orphaned or system metadata; use root
        parts.Add(rootPath);
        break;
    }
    parts.Add(name);
    // Move to parent
    long parent;
    if (!dirParents.TryGetValue(current, out parent) || parent == current)
    {
        parts.Add(rootPath);
        break;
    }
    current = parent;
    depth++;
}

// parts is [child, ..., parent, root] -- reverse to get path order
parts.Reverse();
string path = string.Join("\\", parts);
cache[frn] = path;
return path;
    }
}
'@
    if (-not ([System.Management.Automation.PSTypeName]'MftScanner').Type) {
        Add-Type -TypeDefinition $mftSource -Language CSharp
    }
    $systemDriveLetter = $env:SystemDrive.TrimEnd(':')
    $mftCsvPath = Join-Path $env:TEMP "file-inventory_$($env:COMPUTERNAME).csv"
    $fileInventoryCount = [MftScanner]::EnumerateVolumeToCsv($systemDriveLetter, $mftCsvPath)
    $fileInventoryErrors = ""
} catch {
    $fileInventoryErrors = $_.Exception.Message
}

# ---- Security-Critical Registry Watchlist ----
# Autorunsc already covers persistence (Run, RunOnce, Services, IFEO, AppInit,
# Winlogon, Shell extensions, COM/CLSID, LSA, SSP, Print Monitors, Winsock,
# WMI subscriptions, Netsh, Boot Execute, Known DLLs, Time Providers, etc.)
# This watchlist targets what autorunsc does NOT cover: defense evasion,
# credential theft config, remote access settings, and audit/logging tampering.
$registryWatchlist = @(
    # ===== DEFENSE EVASION / SECURITY WEAKENING =====
    # Windows Defender config + exclusions (attackers add exclusion paths)
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions'
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes'
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\IpAddresses'
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection'
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\SpyNet'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Reporting'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\SpyNet'
    # UAC settings (EnableLUA, ConsentPromptBehavior, etc.)
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    # LSASS protection (RunAsPPL) - prevents credential dumping
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL'
    # Credential Guard / Device Guard
    'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\LsaCfgFlags'
    # AMSI providers (removing/replacing disables script scanning)
    'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
    # Firewall policy via GPO
    'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile'
    'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile'
    'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile'
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile'
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile'
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile'
    # Windows Update (disabling patches)
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    # Certificate trust stores (rogue root CAs for MITM)
    'HKLM:\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates'
    'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates'
    'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates'
    'HKLM:\SOFTWARE\Microsoft\SystemCertificates\CA\Certificates'
    'HKLM:\SOFTWARE\Microsoft\SystemCertificates\Disallowed\Certificates'

    # ===== CREDENTIAL THEFT / AUTHENTICATION =====
    # WDigest plaintext credential caching (UseLogonCredential = 1)
    'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    # CredSSP / credential delegation settings
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation'
    # Kerberos parameters
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
    # NTLM settings (downgrade, restrict, audit)
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
    # AutoLogon credentials (stored in cleartext in Winlogon)
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'

    # ===== REMOTE ACCESS SETTINGS =====
    # RDP (fDenyTSConnections, NLA, security layer)
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    # WinRM (AllowUnencrypted, TrustedHosts, etc.)
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'
    # OpenSSH Server config
    'HKLM:\SOFTWARE\OpenSSH'
    # SMB settings (signing disabled = relay attacks)
    'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'

    # ===== LOGGING / AUDIT TAMPERING =====
    # Event log config (shrinking max size, changing retention = hiding tracks)
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security'
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System'
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application'
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Windows PowerShell'
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Microsoft-Windows-Sysmon/Operational'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application'
    # PowerShell logging (disabling ScriptBlock/Module/Transcription logging)
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
    # Audit policy via registry
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\AuditPolicy'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    # Sysmon service (deleting/disabling = blind spot)
    'HKLM:\SYSTEM\CurrentControlSet\Services\Sysmon64'
    'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv'

    # ===== NETWORK =====
    # DNS client (poisoning via policy)
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    # Proxy settings (redirecting traffic)
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
    # TCP/IP parameters (hosts file path, IP forwarding)
    'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
)

$registrySnapshot = New-Object System.Collections.ArrayList
$registryErrors = New-Object System.Collections.ArrayList
foreach ($regPath in $registryWatchlist) {
    try {
        if (-not (Test-Path $regPath)) { continue }
        $item = Get-Item -Path $regPath -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }
        $values = @{}
        foreach ($valName in $item.GetValueNames()) {
            $valData = $item.GetValue($valName)
            $valKind = $item.GetValueKind($valName).ToString()
            if ($valData -is [byte[]] -and $valData.Length -gt 512) {
                $valData = [Convert]::ToBase64String($valData, 0, 512) + "...(truncated)"
            } elseif ($valData -is [byte[]]) {
                $valData = [Convert]::ToBase64String($valData)
            }
            $values[$valName] = [PSCustomObject]@{
                Value = $valData
                Kind  = $valKind
            }
        }
        $subkeys = @()
        try { $subkeys = @($item.GetSubKeyNames()) } catch {}
        $null = $registrySnapshot.Add([PSCustomObject]@{
            Path        = $regPath
            Values      = $values
            SubkeyCount = $subkeys.Count
            Subkeys     = $(if ($subkeys.Count -le 200) { $subkeys } else { $subkeys[0..199] })
        })
    } catch {
        $null = $registryErrors.Add([PSCustomObject]@{
            Path  = $regPath
            Error = $_.Exception.Message
        })
    }
}
# For keys where each subkey is an individual entry, recurse one level
$recurseOneLevel = @(
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths'
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions'
    'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes'
    'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
    'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
    'HKLM:\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates'
)
foreach ($parentPath in $recurseOneLevel) {
    try {
        if (-not (Test-Path $parentPath)) { continue }
        $childKeys = Get-ChildItem -Path $parentPath -ErrorAction SilentlyContinue
        foreach ($childKey in $childKeys) {
            $childValues = @{}
            foreach ($valName in $childKey.GetValueNames()) {
                $valData = $childKey.GetValue($valName)
                $valKind = $childKey.GetValueKind($valName).ToString()
                if ($valData -is [byte[]] -and $valData.Length -gt 512) {
                    $valData = [Convert]::ToBase64String($valData, 0, 512) + "...(truncated)"
                } elseif ($valData -is [byte[]]) {
                    $valData = [Convert]::ToBase64String($valData)
                }
                $childValues[$valName] = [PSCustomObject]@{
                    Value = $valData
                    Kind  = $valKind
                }
            }
            if ($childValues.Count -gt 0) {
                $cleanPath = $childKey.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
                $null = $registrySnapshot.Add([PSCustomObject]@{
                    Path        = $cleanPath
                    Values      = $childValues
                    SubkeyCount = 0
                    Subkeys     = @()
                })
            }
        }
    } catch {}
}

# ---- Environment Variables ----
$environmentVariables = Get-ChildItem Env: | Select-Object -Property Name, Value

# ---- Installed Applications ----
$installedApps = $null
try {
    $installedApps = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object -Property DisplayName, DisplayVersion, Publisher, InstallLocation, InstallDate
} catch {}

# ---- Scheduled Tasks (non-Microsoft) ----
$scheduledTasks = $null
try {
    $scheduledTasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.Author -and $_.Author -notmatch 'Microsoft' -and $_.State -ne 'Disabled' } |
        Select-Object -Property TaskName, TaskPath, Author, State,
            @{N='Actions'; E={($_.Actions | ForEach-Object { $_.Execute }) -join '; '}},
            @{N='RunAs'; E={$_.Principal.UserId}}
} catch {}

# ---- Non-Microsoft Services ----
$thirdPartyServices = $null
try {
    $thirdPartyServices = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
        $svcPath = $_.PathName -replace '"',''
        $company = ''
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($svcPath)
            $company = $vi.CompanyName
        } catch {}
        if ($company -and $company -notmatch '^Microsoft') {
            [PSCustomObject]@{
                Name        = $_.Name
                DisplayName = $_.DisplayName
                State       = $_.State
                StartMode   = $_.StartMode
                PathName    = $_.PathName
                StartName   = $_.StartName
                Company     = $company
            }
        }
    }
} catch {}

# ---- Non-Microsoft Kernel Drivers ----
$thirdPartyDrivers = $null
try {
    $thirdPartyDrivers = Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.PathName } | ForEach-Object {
        $drvPath = $_.PathName -replace '\\SystemRoot',"$env:SystemRoot" -replace '^\\\?\?\\',''
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($drvPath)
            if ($vi.CompanyName -and $vi.CompanyName -notmatch '^Microsoft') {
                [PSCustomObject]@{
                    Name    = $_.Name
                    Path    = $drvPath
                    Company = $vi.CompanyName
                    Product = $vi.ProductName
                    Version = $vi.ProductVersion
                }
            }
        } catch {}
    }
} catch {}

# ---- Named Pipes ----
$namedPipes = $null
try {
    $namedPipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object {
        $pipeName = $_ -replace '^\\\\.\\pipe\\',''
        [PSCustomObject]@{ Name = $pipeName }
    }
} catch {}

# ---- Credential Guard / VBS Status (WMI) ----
$credentialGuardStatus = $null
try {
    $credentialGuardStatus = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop |
        Select-Object -Property VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning
} catch {}

# ---- ASR Rules ----
$asrRules = $null
try {
    $asrPath = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR'
    $asrEnabled = Get-ItemProperty $asrPath -Name ExploitGuard_ASR_Rules -ErrorAction SilentlyContinue
    $asrRuleValues = Get-ItemProperty "$asrPath\Rules" -ErrorAction SilentlyContinue
    $asrExclusions = Get-ItemProperty "$asrPath\ASROnlyExclusions" -ErrorAction SilentlyContinue
    $asrRules = [PSCustomObject]@{
        Enabled    = $asrEnabled.ExploitGuard_ASR_Rules
        Rules      = $asrRuleValues
        Exclusions = $asrExclusions
    }
} catch {}

# ---- LAPS Detection ----
$lapsInstalled = $null
try {
    $lapsInstalled = [PSCustomObject]@{
        DllExists    = Test-Path 'C:\Program Files\LAPS\CSE\AdmPwd.dll'
        PolicyConfig = $(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -ErrorAction SilentlyContinue)
    }
} catch {}

# ---- AppLocker Effective Policy ----
$appLockerPolicy = $null
try {
    $appLockerPolicy = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
} catch {}

# ---- WEF (Windows Event Forwarding) ----
$wefConfig = $null
try {
    $wefConfig = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction SilentlyContinue
} catch {}

# ---- PowerShell Remoting Session Configs ----
$psSessionConfigs = $null
try {
    $psSessionConfigs = @('Microsoft.PowerShell','Microsoft.PowerShell.Workflow','Microsoft.PowerShell32') | ForEach-Object {
        $cfg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Plugin\$_" -Name ConfigXML -ErrorAction SilentlyContinue
        if ($cfg) { [PSCustomObject]@{ Plugin = $_; ConfigXML = $cfg.ConfigXML } }
    }
} catch {}

# ---- AMSI Providers (resolved DLL paths) ----
$amsiProviders = $null
try {
    $amsiProviders = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction SilentlyContinue | ForEach-Object {
        $clsid = $_.PSChildName
        $dllPath = ''
        try { $dllPath = (Get-ItemProperty "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" -ErrorAction Stop).'(Default)' } catch {}
        [PSCustomObject]@{ CLSID = $clsid; DllPath = $dllPath }
    }
} catch {}

# ---- Certificates with Private Keys ----
$certificates = $null
try {
    $certificates = Get-ChildItem Cert:\LocalMachine\My, Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Select-Object -Property Subject, Issuer, NotAfter, HasPrivateKey, Thumbprint,
            @{N='EKU'; E={($_.EnhancedKeyUsageList.FriendlyName) -join ', '}},
            @{N='Template'; E={($_.Extensions | Where-Object {$_.Oid.FriendlyName -match 'Template'} | ForEach-Object { $_.Format($false) }) -join ''}}
} catch {}

# ---- Cloud Environment Detection ----
$cloudEnvironment = $null
try {
    $cloudEnvironment = [PSCustomObject]@{
        AWS   = Test-Path 'C:\Program Files\Amazon'
        Azure = Test-Path 'C:\WindowsAzure'
        GCP   = Test-Path 'C:\Program Files\Google\Compute Engine'
    }
} catch {}

# ---- Cached Credentials (cmdkey) ----
$cachedCredentials = $null
try {
    $cachedCredentials = & cmdkey /list 2>$null
} catch {}

# ---- AutoLogon Credentials ----
$autoLogon = $null
try {
    $autoLogon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name DefaultUserName, DefaultPassword, DefaultDomainName, AutoAdminLogon, AltDefaultUserName, AltDefaultDomainName -ErrorAction SilentlyContinue
} catch {}

# ---- AlwaysInstallElevated ----
$alwaysInstallElevated = $null
try {
    $hklmVal = (Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -ErrorAction SilentlyContinue).AlwaysInstallElevated
    $hkcuVal = (Get-ItemProperty 'HKCU:\Software\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -ErrorAction SilentlyContinue).AlwaysInstallElevated
    $alwaysInstallElevated = [PSCustomObject]@{ HKLM = $hklmVal; HKCU = $hkcuVal }
} catch {}

# ---- PrintNightmare Point-and-Print ----
$pointAndPrint = $null
try {
    $pointAndPrint = Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Name RestrictDriverInstallationToAdministrators, NoWarningNoElevationOnInstall, UpdatePromptSettings -ErrorAction SilentlyContinue
} catch {}

# ---- .NET Versions ----
$dotNetVersions = $null
try {
    $dotNetVersions = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP' -Recurse -ErrorAction SilentlyContinue |
        Get-ItemProperty -Name Version -ErrorAction SilentlyContinue |
        Where-Object { $_.Version } |
        Select-Object -Property PSChildName, Version -Unique
} catch {}

# ---- Sysmon Configuration Details ----
$sysmonConfig = $null
try {
    $sysmonConfig = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters' -Name HashingAlgorithm, Options -ErrorAction SilentlyContinue
} catch {}

# ---- WSL Distributions ----
$wslDistributions = $null
try {
    $wslDistributions = Get-ChildItem 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue | ForEach-Object {
        Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue | Select-Object -Property DistributionName, BasePath, State, DefaultUid
    }
} catch {}

# ---- Container Detection ----
$insideContainer = $null
try {
    $insideContainer = (Test-Path "$env:SystemRoot\System32\cexecsvc.exe") -or
        ($null -ne (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Services\cexecsvc' -ErrorAction SilentlyContinue))
} catch {}

# ---- SAM/SYSTEM Backup Files ----
$samBackups = $null
try {
    $samPaths = @(
        "$env:SystemRoot\repair\SAM","$env:SystemRoot\System32\config\RegBack\SAM",
        "$env:SystemRoot\repair\SYSTEM","$env:SystemRoot\System32\config\RegBack\SYSTEM"
    )
    $samBackups = $samPaths | Where-Object { Test-Path $_ } | ForEach-Object {
        $f = Get-Item $_
        [PSCustomObject]@{ Path = $_; Size = $f.Length; LastWriteTime = $f.LastWriteTime }
    }
} catch {}

# ---- Unattend/GPP Credential Files ----
$unattendFiles = $null
try {
    $uaPaths = @(
        "$env:WINDIR\sysprep\sysprep.xml","$env:WINDIR\Panther\Unattend.xml",
        "$env:WINDIR\Panther\Unattended.xml","$env:WINDIR\System32\Sysprep\unattend.xml"
    )
    $unattendFiles = $uaPaths | Where-Object { Test-Path $_ }
} catch {}

# ---- Printers ----
$printers = $null
try {
    $printers = Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue |
        Select-Object -Property Name, DriverName, PortName, Shared, Published, Network
} catch {}

# ---- Token Privileges ----
$tokenPrivileges = $null
try {
    $tokenPrivileges = & whoami /priv /fo csv 2>$null | ConvertFrom-Csv
} catch {}

# ---- Installed Hotfixes ----
$installedHotfixes = $null
try {
    $installedHotfixes = Get-HotFix -ErrorAction SilentlyContinue |
        Select-Object -Property HotFixID, Description, InstalledOn, InstalledBy
} catch {}

# ---- DNS Cache ----
$dnsCache = $null
try {
    $dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue |
        Select-Object -Property Entry, RecordName, RecordType, Status, Data, TimeToLive
} catch {}

# ---- Saved RDP Connections ----
$savedRdpConnections = $null
try {
    $savedRdpConnections = Get-ChildItem 'HKCU:\Software\Microsoft\Terminal Server Client\Servers' -ErrorAction SilentlyContinue | ForEach-Object {
        $server = $_.PSChildName
        $hint = (Get-ItemProperty $_.PSPath -Name UsernameHint -ErrorAction SilentlyContinue).UsernameHint
        [PSCustomObject]@{ Server = $server; UsernameHint = $hint }
    }
} catch {}

# ---- PuTTY Saved Sessions ----
$puttySessions = $null
try {
    $puttySessions = Get-ChildItem 'HKCU:\Software\SimonTatham\PuTTY\Sessions' -ErrorAction SilentlyContinue | ForEach-Object {
        $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            SessionName = $_.PSChildName
            HostName    = $props.HostName
            UserName    = $props.UserName
            PortNumber  = $props.PortNumber
            Protocol    = $props.Protocol
            ProxyHost   = $props.ProxyHost
        }
    }
} catch {}

# ---- PowerShell Console History ----
$psHistory = $null
try {
    $usersDir = Split-Path $env:USERPROFILE -Parent
    $psHistory = New-Object System.Collections.ArrayList
    foreach ($userDir in (Get-ChildItem $usersDir -Directory -ErrorAction SilentlyContinue)) {
        $histPath = Join-Path $userDir.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path $histPath) {
            $size = (Get-Item $histPath).Length
            # Collect last 200 lines only to avoid bloat
            $lines = Get-Content $histPath -Tail 200 -ErrorAction SilentlyContinue
            $null = $psHistory.Add([PSCustomObject]@{
                User  = $userDir.Name
                Path  = $histPath
                Size  = $size
                Lines = $lines
            })
        }
    }
} catch {}

# ---- Recent Security Events (logon, process creation, PS scriptblock) ----
$recentEvents = $null
try {
    $recentEvents = @{}
    # Last 100 logon events (4624)
    try {
        $recentEvents['Logon4624'] = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 100 -ErrorAction SilentlyContinue |
            Select-Object -Property TimeCreated, Id, @{N='Message'; E={$_.Message.Substring(0, [Math]::Min(500, $_.Message.Length))}}
    } catch {}
    # Last 50 failed logons (4625)
    try {
        $recentEvents['FailedLogon4625'] = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 50 -ErrorAction SilentlyContinue |
            Select-Object -Property TimeCreated, Id, @{N='Message'; E={$_.Message.Substring(0, [Math]::Min(500, $_.Message.Length))}}
    } catch {}
    # Last 50 process creation events (4688)
    try {
        $recentEvents['ProcessCreation4688'] = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 50 -ErrorAction SilentlyContinue |
            Select-Object -Property TimeCreated, Id, @{N='Message'; E={$_.Message.Substring(0, [Math]::Min(500, $_.Message.Length))}}
    } catch {}
    # Last 50 PowerShell ScriptBlock events (4104)
    try {
        $recentEvents['ScriptBlock4104'] = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 50 -ErrorAction SilentlyContinue |
            Select-Object -Property TimeCreated, Id, @{N='Message'; E={$_.Message.Substring(0, [Math]::Min(1000, $_.Message.Length))}}
    } catch {}
} catch {}

# ---- DPAPI Master Key Inventory ----
$dpapiKeys = $null
try {
    $dpapiKeys = New-Object System.Collections.ArrayList
    $protectDirs = @("$env:APPDATA\Microsoft\Protect", "$env:LOCALAPPDATA\Microsoft\Protect")
    foreach ($dir in $protectDirs) {
        if (Test-Path $dir) {
            Get-ChildItem $dir -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $null = $dpapiKeys.Add([PSCustomObject]@{
                    Path = $_.FullName
                    Name = $_.Name
                    LastWriteTime = $_.LastWriteTime
                    Length = $_.Length
                })
            }
        }
    }
    # Credential files
    $credDirs = @("$env:APPDATA\Microsoft\Credentials", "$env:LOCALAPPDATA\Microsoft\Credentials")
    foreach ($dir in $credDirs) {
        if (Test-Path $dir) {
            Get-ChildItem $dir -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $null = $dpapiKeys.Add([PSCustomObject]@{
                    Path = $_.FullName
                    Name = $_.Name
                    LastWriteTime = $_.LastWriteTime
                    Length = $_.Length
                })
            }
        }
    }
} catch {}

# ---- WiFi Profiles ----
$wifiProfiles = $null
try {
    $wifiOutput = & netsh wlan show profiles 2>$null
    if ($wifiOutput) {
        $wifiProfiles = $wifiOutput | Select-String 'All User Profile' | ForEach-Object {
            $name = ($_ -split ':')[1].Trim()
            [PSCustomObject]@{ SSID = $name }
        }
    }
} catch {}

# ---- Mapped Drives ----
$mappedDrives = $null
try {
    $mappedDrives = Get-CimInstance Win32_MappedLogicalDisk -ErrorAction SilentlyContinue |
        Select-Object -Property Name, ProviderName, SessionID, Size, FreeSpace
} catch {}

# ---- Hosts File ----
$hostsFileContent = $null
try {
    $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
    $hostsFileContent = (Get-Content $hostsPath -ErrorAction SilentlyContinue | Where-Object { $_ -and $_ -notmatch '^\s*#' }) -join "`n"
} catch {}

# ---- Service Binary ACLs (for offline priv-esc analysis) ----
$serviceBinaryAcls = $null
try {
    $serviceBinaryAcls = New-Object System.Collections.ArrayList
    $allServices = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName }
    foreach ($svc in $allServices) {
        $binPath = $svc.PathName -replace '"','' -replace '\s+-.*$','' -replace '\s+/.*$',''
        if (-not (Test-Path $binPath -ErrorAction SilentlyContinue)) { continue }
        try {
            $acl = Get-Acl $binPath -ErrorAction Stop
            $null = $serviceBinaryAcls.Add([PSCustomObject]@{
                ServiceName = $svc.Name
                BinaryPath  = $binPath
                Owner       = $acl.Owner
                SDDL        = $acl.Sddl
            })
        } catch {}
    }
} catch {}

# ---- Scheduled Task Binary ACLs ----
$taskBinaryAcls = $null
try {
    $taskBinaryAcls = New-Object System.Collections.ArrayList
    $allTasks = Get-ScheduledTask -ErrorAction SilentlyContinue
    foreach ($task in $allTasks) {
        foreach ($action in $task.Actions) {
            if (-not $action.Execute) { continue }
            $exePath = $action.Execute -replace '"',''
            if (-not (Test-Path $exePath -ErrorAction SilentlyContinue)) { continue }
            try {
                $acl = Get-Acl $exePath -ErrorAction Stop
                $null = $taskBinaryAcls.Add([PSCustomObject]@{
                    TaskName   = $task.TaskName
                    TaskPath   = $task.TaskPath
                    BinaryPath = $exePath
                    RunAs      = $task.Principal.UserId
                    Owner      = $acl.Owner
                    SDDL       = $acl.Sddl
                })
            } catch {}
        }
    }
} catch {}

# ---- PATH Directory ACLs ----
$pathDirAcls = $null
try {
    $pathDirAcls = ($env:PATH -split ';') | Where-Object { $_ -and (Test-Path $_) } | ForEach-Object {
        try {
            $acl = Get-Acl $_ -ErrorAction Stop
            [PSCustomObject]@{ Path = $_; Owner = $acl.Owner; SDDL = $acl.Sddl }
        } catch {}
    }
} catch {}

# ---- Named Pipe SDDLs (top 200 for size control) ----
$namedPipeAcls = $null
try {
    $pipeNames = [System.IO.Directory]::GetFiles('\\.\pipe\') | Select-Object -First 200
    $namedPipeAcls = New-Object System.Collections.ArrayList
    foreach ($pipe in $pipeNames) {
        $pipeName = $pipe -replace '^\\\\.\\pipe\\',''
        try {
            $acl = Get-Acl "\\.\pipe\$pipeName" -ErrorAction Stop
            $null = $namedPipeAcls.Add([PSCustomObject]@{ Name = $pipeName; SDDL = $acl.Sddl })
        } catch {
            $null = $namedPipeAcls.Add([PSCustomObject]@{ Name = $pipeName; SDDL = 'ACCESS_DENIED' })
        }
    }
} catch {}

# ---- SMB Share ACLs ----
$shareAcls = $null
try {
    $shareAcls = Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object {
        $shareAccess = Get-SmbShareAccess -Name $_.Name -ErrorAction SilentlyContinue |
            Select-Object -Property AccountName, AccessControlType, AccessRight
        [PSCustomObject]@{
            ShareName   = $_.Name
            Path        = $_.Path
            Permissions = $shareAccess
        }
    }
} catch {}

# ---- Home Directory ACLs ----
$homeDirAcls = $null
try {
    $usersDir2 = Split-Path $env:USERPROFILE -Parent
    $homeDirAcls = Get-ChildItem $usersDir2 -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $acl = Get-Acl $_.FullName -ErrorAction Stop
            [PSCustomObject]@{ Path = $_.FullName; Owner = $acl.Owner; SDDL = $acl.Sddl }
        } catch {}
    }
} catch {}

$dateTimeFinished = (Get-Date).ToString('o')
[PSCustomObject]@{
    SystemUUID = $systemUUID
    SnapshotTime = $dateTimeFinished
    ComputerInfo = $computerInfo
    DiskVolumes = $diskVolumes
    NetAdapters = $netAdapters
    DnsSearchSuffixes = $dnsSearchSuffixes
    DnsServers = $dnsServers
    IpAddresses = $ipAddresses
    ArpCache = $arpCache
    Routes = $routes
    TcpConnections = $tcpConnections
    UdpConnections = $udpConnections
    Processes = $processes
    Users = $users
    Groups = $groups
    Members = $members
    Shares = $shares
    SecurityProducts = $securityProducts
    DefenderStatus = $defenderStatus
    EDRServices = $edrServices
    FirewallProfiles = $firewallProfiles
    FirewallRules = $firewallRules
    LoggedOnUsers = $loggedOnUsers
    WinRMSessions = $winrmSessions
    SSHSessions = $sshSessions
    SecurityOptions = $securityOptions
    AuditPolicies = $auditPolicies
    IsDomainController = $isDomainController
    DomainUsers = $domainUsers
    DomainServiceAccounts = $domainServiceAccounts
    DomainGroups = $domainGroups
    DomainComputers = $domainComputers
    DomainGroupMemberships = $domainGroupMemberships
    GPOs = $gpos
    Autorunsc = $autorunsc_stdout
    AutorunscErrors = $autorunsc_stderr
    UserExecutables = $userExecutables
    FileInventoryCount = $fileInventoryCount
    FileInventoryCsvPath = $mftCsvPath
    FileInventoryErrors = $fileInventoryErrors
    RegistrySnapshot = $registrySnapshot
    RegistryErrors = $registryErrors
    EnvironmentVariables = $environmentVariables
    InstalledApps = $installedApps
    ScheduledTasks = $scheduledTasks
    ThirdPartyServices = $thirdPartyServices
    ThirdPartyDrivers = $thirdPartyDrivers
    NamedPipes = $namedPipes
    CredentialGuardStatus = $credentialGuardStatus
    ASRRules = $asrRules
    LAPSInstalled = $lapsInstalled
    AppLockerPolicy = $appLockerPolicy
    WEFConfig = $wefConfig
    PSSessionConfigs = $psSessionConfigs
    AMSIProviders = $amsiProviders
    Certificates = $certificates
    CloudEnvironment = $cloudEnvironment
    CachedCredentials = $cachedCredentials
    AutoLogon = $autoLogon
    AlwaysInstallElevated = $alwaysInstallElevated
    PointAndPrint = $pointAndPrint
    DotNetVersions = $dotNetVersions
    SysmonConfig = $sysmonConfig
    WSLDistributions = $wslDistributions
    InsideContainer = $insideContainer
    SAMBackups = $samBackups
    UnattendFiles = $unattendFiles
    Printers = $printers
    TokenPrivileges = $tokenPrivileges
    InstalledHotfixes = $installedHotfixes
    DnsCache = $dnsCache
    SavedRdpConnections = $savedRdpConnections
    PuttySessions = $puttySessions
    PSHistory = $psHistory
    RecentEvents = $recentEvents
    DPAPIKeys = $dpapiKeys
    WifiProfiles = $wifiProfiles
    MappedDrives = $mappedDrives
    HostsFileContent = $hostsFileContent
    ServiceBinaryAcls = $serviceBinaryAcls
    TaskBinaryAcls = $taskBinaryAcls
    PathDirAcls = $pathDirAcls
    NamedPipeAcls = $namedPipeAcls
    ShareAcls = $shareAcls
    HomeDirAcls = $homeDirAcls
}
}

if ($ReturnObject) {
    $snapshot
    return
}

# ---- Save JSON output ----
Write-Host "Saving JSON..."
$outPath = Join-Path $OutputDir "system-info.json"

function Save-SnapshotJson {
    param($Result, [string]$FilePath)
    $sb = [System.Text.StringBuilder]::new(2 * 1024 * 1024)
    $null = $sb.Append('{')
    $first = $true
    foreach ($prop in $Result.PSObject.Properties) {
        if (-not $first) { $null = $sb.Append(',') }
        $first = $false
        $propName = $prop.Name -replace '"', '\"'
        $null = $sb.Append("`n`"$propName`": ")
        try {
            $json = $prop.Value | ConvertTo-Json -Depth 5 -Compress -WarningAction SilentlyContinue
            if ($null -eq $json) { $json = 'null' }
            $null = $sb.Append($json)
        } catch {
            $null = $sb.Append('null')
        }
    }
    $null = $sb.Append("`n}")
    [System.IO.File]::WriteAllText($FilePath, $sb.ToString(), [System.Text.Encoding]::UTF8)
}

Save-SnapshotJson -Result $snapshot -FilePath $outPath
$sizeMB = [math]::Round((Get-Item $outPath).Length / 1MB, 1)
Write-Host "Collection complete: $outPath ($sizeMB MB)"
Write-Host "Fields: $($snapshot.PSObject.Properties.Count)"
