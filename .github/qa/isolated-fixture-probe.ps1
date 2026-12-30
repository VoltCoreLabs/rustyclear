# Stage A administrative bootstrap only. A successful result is a build/token
# probe, NOT authority to execute either retained binary. Never run on a
# personal/self-hosted computer or from an untrusted pull request.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or
    $env:GITHUB_REF -ne 'refs/heads/main' -or
    $env:GITHUB_REPOSITORY -cne 'VoltCoreLabs/rustyclear' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or
    ![Environment]::Is64BitProcess -or $env:GITHUB_SHA -cnotmatch '^[0-9a-f]{40}$') {
    throw 'Stage A requires explicit hosted Windows x64 main dispatch'
}

# No existing account/directory ACL is repaired or changed. Every new
# directory is atomically create-new with the explicit protected DACL.
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class RustyClearStageA {
    const string Root = @"C:\RustyClearQualification";
    [StructLayout(LayoutKind.Sequential)] struct SA {
        public uint Size; public IntPtr Descriptor; public int Inherit;
    }
    [StructLayout(LayoutKind.Sequential)] struct SI {
        public uint Size; public IntPtr Reserved, Desktop, Title;
        public uint X,Y,XSize,YSize,XChars,YChars,Fill,Flags;
        public ushort Show, ReservedSize; public IntPtr ReservedBytes,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)] struct PI {
        public IntPtr Process,Thread; public uint ProcessId,ThreadId;
    }
    [StructLayout(LayoutKind.Sequential)] struct Info {
        public uint Attr; public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;
        public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,uint version,out IntPtr sd,IntPtr size);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern bool CreateDirectoryW(string path,ref SA sa);
    [DllImport("kernel32.dll",ExactSpelling=true)]
    static extern IntPtr LocalFree(IntPtr p);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern bool CreateProcessWithLogonW(string user,string domain,IntPtr password,uint logon,
        string application,StringBuilder command,uint flags,IntPtr env,string cwd,ref SI startup,out PI child);
    [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)]
    static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)]
    static extern bool GetExitCodeProcess(IntPtr handle,out uint code);
    [DllImport("kernel32.dll",ExactSpelling=true)]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint sharing,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true,ExactSpelling=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file,out Info info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,StringBuilder path,uint size,uint flags);
    [DllImport("advapi32.dll",ExactSpelling=true)]
    static extern uint GetSecurityInfo(SafeFileHandle file,uint objectType,uint securityInfo,
        out IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);

    public static void NewRoot(string sid) {
        // User may create its own work directory, but may not delete another
        // root child. Protected input/publish descriptors override inheritance.
        NewDirectory(Root,"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200AD;;;"+sid+")(A;OICIIO;FA;;;"+sid+")");
        NewDirectory(Root+@"\input","D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;"+sid+")");
        NewDirectory(Root+@"\publish","D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    }
    static void NewDirectory(string path,string sddl) {
        IntPtr sd;
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,out sd,IntPtr.Zero))
            throw new InvalidOperationException("Protected descriptor unavailable");
        try {
            SA sa=new SA { Size=(uint)Marshal.SizeOf(typeof(SA)),Descriptor=sd,Inherit=0 };
            if(!CreateDirectoryW(path,ref sa)) throw new InvalidOperationException("New protected directory unavailable");
        } finally { LocalFree(sd); }
    }
    public static uint RunProfile(string user,SecureString password) {
        // LOGON_WITH_PROFILE, target profile environment (NULL), no std-handle
        // inheritance configuration, no caller password/command/env transfer.
        // No desktop or session ACL changes; unsupported hosts fail closed.
        string app=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe");
        var command=new StringBuilder("\""+app+"\" -NoLogo -NoProfile -NonInteractive -File \""+Root+@"\input\isolated-fixture-build.ps1"+"\"");
        SI si=new SI { Size=(uint)Marshal.SizeOf(typeof(SI)) };
        PI child;
        IntPtr secret=Marshal.SecureStringToGlobalAllocUnicode(password);
        try {
            if(!CreateProcessWithLogonW(user,".",secret,1,app,command,0,IntPtr.Zero,Root,ref si,out child))
                throw new InvalidOperationException("Alternate account profile launch unavailable");
        } finally { Marshal.ZeroFreeGlobalAllocUnicode(secret); }
        try {
            if(child.Process==IntPtr.Zero || child.Thread==IntPtr.Zero)
                throw new InvalidOperationException("Invalid child handle");
            uint wait=WaitForSingleObject(child.Process,25*60*1000);
            uint code;
            if(wait!=0 || !GetExitCodeProcess(child.Process,out code))
                throw new InvalidOperationException("Alternate account observation unavailable");
            return code;
        } finally {
            if(child.Thread!=IntPtr.Zero) CloseHandle(child.Thread);
            if(child.Process!=IntPtr.Zero) CloseHandle(child.Process);
        }
    }

    // Privileged publication must not follow a reparse/hardlink or arbitrary
    // path supplied by the standard account. Read only the fixed expected
    // files after final canonical handle/attribute/size checks; hold the
    // same read handle through verification and copying. No broad work read.
    static void CheckParents(string path) {
        string work=Root+@"\work";
        string project=work+@"\project";
        string target=project+@"\target";
        string debug=target+@"\debug";
        string[] parents;
        if(String.Equals(path,work+@"\provenance.json",StringComparison.Ordinal))
            parents=new[]{Root,work};
        else if(String.Equals(path,debug+@"\examples\rustyclear-standard-fixture-child.exe",StringComparison.Ordinal))
            parents=new[]{Root,work,project,target,debug,debug+@"\examples"};
        else if(String.Equals(Path.GetDirectoryName(path),debug+@"\deps",StringComparison.Ordinal) &&
                System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(path),@"\Arustyclear_windows-[a-f0-9]{16}\.exe\z"))
            parents=new[]{Root,work,project,target,debug,debug+@"\deps"};
        else throw new InvalidOperationException("Unexpected fixed artifact path");
        foreach(string parent in parents) {
            uint attrs=(uint)File.GetAttributes(parent);
            if((attrs&0x10u)==0 || (attrs&(0x4u|0x40u|0x400u|0x1000u|0x40000u|0x100000u|0x400000u))!=0)
                throw new InvalidOperationException("Unsafe fixed artifact parent");
        }
        // This top-down metadata check is not atomic against same-account
        // substitutions. No artifact bytes until the final protected read
        // handle's canonical name, ordinary type/links/owner and cap pass.
    }
    static FileStream OpenExact(string path,long cap,string expectedOwner) {
        CheckParents(path);
        SafeFileHandle handle=CreateFileW(path,0x80000000,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
        if(handle.IsInvalid) { handle.Dispose(); throw new InvalidOperationException("Expected artifact unavailable"); }
        try {
            Info i;
            StringBuilder finalName=new StringBuilder(32768);
            uint length=GetFinalPathNameByHandleW(handle,finalName,32768,0);
            long bytes;
            if(!GetFileInformationByHandle(handle,out i) || length==0 || length>=32768 ||
                !String.Equals(finalName.ToString(),@"\\?\"+path,StringComparison.Ordinal) ||
                i.Links!=1 || (i.Attr & (0x10u|0x40u|0x400u|0x1000u|0x40000u|0x100000u|0x400000u))!=0)
                throw new InvalidOperationException("Unsafe artifact");
            bytes=((long)i.SizeHigh<<32)|i.SizeLow;
            if(bytes<=0 || bytes>cap) throw new InvalidOperationException("Artifact size unavailable");
            IntPtr actualOwner,descriptor;
            uint result=GetSecurityInfo(handle,1,1,out actualOwner,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out descriptor);
            try {
                if(result!=0 || actualOwner==IntPtr.Zero || descriptor==IntPtr.Zero ||
                    !String.Equals(new System.Security.Principal.SecurityIdentifier(actualOwner).Value,expectedOwner,StringComparison.Ordinal))
                    throw new InvalidOperationException("Artifact owner unavailable");
            } finally { if(descriptor!=IntPtr.Zero) LocalFree(descriptor); }
            return new FileStream(handle,FileAccess.Read);
        } catch { handle.Dispose(); throw; }
    }
    public static string ReadManifest(string owner) {
        using(FileStream source=OpenExact(Root+@"\work\provenance.json",16384,owner))
        using(StreamReader reader=new StreamReader(source,new UTF8Encoding(false,true),true))
            return reader.ReadToEnd();
    }
    static string ReadExactly(FileStream input,long size,FileStream output) {
        byte[] buffer=new byte[65536];
        using(IncrementalHash hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256)) {
            long remaining=size;
            while(remaining>0) {
                int count=input.Read(buffer,0,(int)Math.Min(remaining,buffer.Length));
                if(count<=0) throw new InvalidOperationException("Incomplete artifact");
                hash.AppendData(buffer,0,count);
                if(output!=null) output.Write(buffer,0,count);
                remaining-=count;
            }
            if(input.ReadByte()!=-1) throw new InvalidOperationException("Artifact length changed");
            return BitConverter.ToString(hash.GetHashAndReset()).Replace("-","").ToLowerInvariant();
        }
    }
    static void CopyVerified(string src,string dest,string digest,long size,long cap,string owner) {
        using(FileStream file=OpenExact(src,cap,owner)) {
            if(file.Length!=size) throw new InvalidOperationException("Artifact length mismatch");
            if(!String.Equals(ReadExactly(file,size,null),digest,StringComparison.Ordinal))
                throw new InvalidOperationException("Artifact digest mismatch");
            file.Position=0;
            using(FileStream output=new FileStream(dest,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                if(!String.Equals(ReadExactly(file,size,output),digest,StringComparison.Ordinal)||output.Length!=size)
                    throw new InvalidOperationException("Artifact copy mismatch");
                output.Flush(true);
            }
        }
    }
    public static void Publish(string harness,string childHash,long childBytes,string harnessHash,long harnessBytes,string owner) {
        if(!System.Text.RegularExpressions.Regex.IsMatch(harness,@"\Arustyclear_windows-[a-f0-9]{16}\.exe\z"))
            throw new InvalidOperationException("Unexpected test artifact name");
        const string Target=Root+@"\work\project\target\debug";
        CopyVerified(Target+@"\examples\rustyclear-standard-fixture-child.exe",Root+@"\publish\rustyclear-standard-fixture-child.exe",childHash,childBytes,64L*1024*1024,owner);
        CopyVerified(Target+@"\deps\"+harness,Root+@"\publish\rustyclear-windows-test.exe",harnessHash,harnessBytes,512L*1024*1024,owner);
    }
}
'@

$root = 'C:\RustyClearQualification'
if ($env:SystemDrive -ine 'C:' -or [IO.DriveInfo]::new('C').DriveType -ne [IO.DriveType]::Fixed -or
    ((Get-Item -LiteralPath 'C:\' -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Fixed local qualification volume unavailable'
}
$inputDir = Join-Path $root 'input'
$workspace = [IO.Path]::GetFullPath($env:GITHUB_WORKSPACE)
$commit = (& git -C $workspace rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -cne $env:GITHUB_SHA) { throw 'Exact source commit unavailable' }
& git -C $workspace diff --quiet HEAD --
if ($LASTEXITCODE -ne 0) { throw 'Modified tracked checkout unavailable' }
if (Test-Path -LiteralPath $root) { throw 'Fixed qualification root must be absent' }

# Only reviewed regular tracked project files, never .git or a symlink.
$tree = & git -C $workspace ls-tree -r --full-tree $commit
if ($LASTEXITCODE -ne 0 -or $tree.Count -gt 10000) { throw 'Source tree unavailable' }
foreach ($row in $tree) {
    if ($row -cnotmatch '^100(644|755) blob [0-9a-f]{40}\t') { throw 'Nonordinary source entry' }
}

# Fresh local Users-only account; password never enters a managed string,
# arguments, environment, manifest, or stdout. The disposable VM owns cleanup.
$name = 'rcqa-' + [Guid]::NewGuid().ToString('N').Substring(0,10)
$password = New-Object Security.SecureString
$random = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($random) } finally { $rng.Dispose() }
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*'
foreach ($c in ('Aa7!'.ToCharArray())) { $password.AppendChar($c) }
foreach ($b in $random) { $password.AppendChar($alphabet[$b % $alphabet.Length]) }
[Array]::Clear($random,0,$random.Length)
$password.MakeReadOnly()
try {
    $user = New-LocalUser -Name $name -Password $password -Description 'Disposable RustyClear stage A build only' -AccountExpires (Get-Date).AddHours(2)
    $sid = $user.SID.Value
    if ($sid -cnotmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$') { throw 'Fresh local account unavailable' }
    $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    if (!(Get-LocalGroupMember -SID $usersSid | Where-Object { $_.SID -eq $user.SID })) {
        Add-LocalGroupMember -SID $usersSid -Member $user
    }
    if ((Get-LocalGroupMember -SID $adminsSid | Where-Object { $_.SID -eq $user.SID }) -or
        !(Get-LocalGroupMember -SID $usersSid | Where-Object { $_.SID -eq $user.SID })) {
        throw 'Fresh Users-only account unavailable'
    }
    [RustyClearStageA]::NewRoot($sid)
    $archive = Join-Path $inputDir 'source.zip'
    & git -C $workspace archive --format=zip --output=$archive $commit
    if ($LASTEXITCODE -ne 0) { throw 'Source archive unavailable' }
    Copy-Item -LiteralPath (Join-Path $workspace '.github\qa\isolated-fixture-build.ps1') -Destination (Join-Path $inputDir 'isolated-fixture-build.ps1')

    # Stage only the exact official pinned toolchain installed by this job,
    # never the admin profile, rustup config/downloads or Cargo cache.
    $toolchainName = '1.101.0-x86_64-pc-windows-msvc'
    $rustc = (& rustup which --toolchain $toolchainName rustc).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Pinned toolchain unavailable' }
    $toolchain = [IO.Path]::GetFullPath((Split-Path (Split-Path $rustc -Parent) -Parent))
    $expectedRoot = Join-Path $env:USERPROFILE ('.rustup\toolchains\' + $toolchainName)
    if ($toolchain -ine $expectedRoot -or !(Test-Path -LiteralPath (Join-Path $toolchain 'bin\cargo.exe') -PathType Leaf)) {
        throw 'Unexpected pinned toolchain root'
    }
    foreach ($ancestor in @($env:USERPROFILE,(Join-Path $env:USERPROFILE '.rustup'),(Join-Path $env:USERPROFILE '.rustup\toolchains'),$toolchain)) {
        if ((Get-Item -LiteralPath $ancestor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Toolchain root reparse unavailable' }
    }
    $destination = Join-Path $inputDir 'toolchain'
    $pending = [Collections.Generic.Stack[object]]::new()
    $pending.Push(@($toolchain,$destination))
    $count = 0
    [long]$total = 0
    while ($pending.Count -gt 0) {
        $pair = $pending.Pop()
        if ((Get-Item -LiteralPath $pair[0] -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Toolchain reparse unavailable' }
        [void][IO.Directory]::CreateDirectory($pair[1])
        foreach ($entry in Get-ChildItem -LiteralPath $pair[0] -Force) {
            $count++
            if ($count -gt 30000 -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Toolchain bounds unavailable' }
            $dest = Join-Path $pair[1] $entry.Name
            if ($entry.PSIsContainer) { $pending.Push(@($entry.FullName,$dest)) }
            else {
                $total += $entry.Length
                if ($total -gt 4GB) { throw 'Toolchain bounds unavailable' }
                Copy-Item -LiteralPath $entry.FullName -Destination $dest
            }
        }
    }
    $archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    @{
        commit=$commit
        archive_sha256=$archiveHash
        rust='1.101.0'
        target='x86_64-pc-windows-msvc'
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $inputDir 'source.json') -Encoding UTF8

    $code = [RustyClearStageA]::RunProfile($name,$password)
    if ($code -ne 0) { throw ('Stage A profile/token/build unavailable, exit ' + $code) }
    # Closed bounded JSON: exact keys once, typed scalar fields only.
    # No extra fields or duplicate aliases passed to privileged hashing.
    $text = [RustyClearStageA]::ReadManifest($sid)
    $document = [System.Text.Json.JsonDocument]::Parse([string]$text,[System.Text.Json.JsonDocumentOptions]::new())
    try {
        $element = $document.RootElement
        if ($element.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { throw 'Build provenance unavailable' }
        $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($property in $element.EnumerateObject()) {
            if (!$keys.Add($property.Name)) { throw 'Duplicate provenance field' }
        }
        $expectedKeys = @('commit','archive_sha256','rust','target','token_probe','harness','child_sha256','child_bytes','test_sha256','test_bytes')
        if ($keys.Count -ne $expectedKeys.Count) { throw 'Unexpected provenance fields' }
        foreach ($key in $expectedKeys) { if (!$keys.Contains($key)) { throw 'Missing provenance field' } }
        $manifest = @{}
        foreach ($key in $expectedKeys) {
            $value = $element.GetProperty($key)
            if ($key -in @('child_bytes','test_bytes')) { $manifest[$key] = $value.GetInt64() }
            else { $manifest[$key] = $value.GetString() }
        }
    } finally { $document.Dispose() }
    if ($manifest.commit -cne $commit -or $manifest.archive_sha256 -cne $archiveHash -or $manifest.rust -cne '1.101.0' -or
        $manifest.target -cne 'x86_64-pc-windows-msvc' -or $manifest.token_probe -cne 'passed' -or
        $manifest.child_sha256 -cnotmatch '^[0-9a-f]{64}$' -or $manifest.test_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $manifest.harness -cnotmatch '^rustyclear_windows-[a-f0-9]{16}\.exe$' -or
        $manifest.child_bytes -lt 1 -or $manifest.child_bytes -gt 64MB -or
        $manifest.test_bytes -lt 1 -or $manifest.test_bytes -gt 512MB) {
        throw 'Build provenance unavailable'
    }
    [RustyClearStageA]::Publish($manifest.harness,$manifest.child_sha256,[long]$manifest.child_bytes,$manifest.test_sha256,[long]$manifest.test_bytes,$sid)
    # Construct closed, redacted manifest from validated/rehashed fixed data;
    # never publish the account, profile, toolchain cache, logs, or source.
    $report = [ordered]@{
        source_commit=$commit
        source_archive_sha256=$archiveHash
        rust='1.101.0'
        target='x86_64-pc-windows-msvc'
        compile_root='C:\RustyClearQualification\work\project'
        token_probe='passed'
        fixture_executed=$false
        child_sha256=$manifest.child_sha256
        child_bytes=[long]$manifest.child_bytes
        test_sha256=$manifest.test_sha256
        test_bytes=[long]$manifest.test_bytes
    }
    $report | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $root 'publish\provenance.json') -Encoding UTF8
    $report | ConvertTo-Json -Compress | Write-Output
} finally {
    $password.Dispose()
}
