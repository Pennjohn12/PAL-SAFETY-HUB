# Read-only metadata validation. Dot-sourcing defines helpers only.
# CLOUD tags are allowed only within this exact OneDrive tree, never cache/Temp/runtime.
function Get-P6PathMetadata([string]$Path) {
  if(-not ('P6CloudPathMetadata' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public sealed class P6CloudPathMetadata {
 public uint Attributes;public uint Tag;public string Canonical;
 [StructLayout(LayoutKind.Sequential)] struct AttributeTag {public uint Attributes;public uint Tag;}
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle file,int info,out AttributeTag data,uint size);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,StringBuilder name,uint size,uint flags);
 public static P6CloudPathMetadata Read(string path) {
  // READ_ATTRIBUTES only; OPEN_REPARSE_POINT + BACKUP_SEMANTICS + OPEN_NO_RECALL.
  // No file-content read, hydration request, write or reparse traversal at leaf.
  using(var handle=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02300000,IntPtr.Zero)) {
   if(handle.IsInvalid)throw new Win32Exception(Marshal.GetLastWin32Error());
   AttributeTag data;if(!GetFileInformationByHandleEx(handle,9,out data,8))throw new Win32Exception(Marshal.GetLastWin32Error());
   var name=new StringBuilder(32768);uint count=GetFinalPathNameByHandleW(handle,name,(uint)name.Capacity,0);
   if(count==0)throw new Win32Exception(Marshal.GetLastWin32Error());if(count>=name.Capacity)throw new Exception("P6_PATH_CANONICAL_CAP");
   return new P6CloudPathMetadata{Attributes=data.Attributes,Tag=data.Tag,Canonical=name.ToString()};
  }
 }
}
'@
  }
  return [P6CloudPathMetadata]::Read($Path)
}
function Assert-P6PathComponent([string]$Path,$Metadata,[bool]$AllowCloud) {
  $expected=[IO.Path]::GetFullPath($Path)
  $canonical=[string]$Metadata.Canonical
  if($canonical.StartsWith('\\?\')){$canonical=$canonical.Substring(4)}
  if(-not [string]::Equals($expected,$canonical,[StringComparison]::OrdinalIgnoreCase)){throw 'P6_PATH_CANONICAL_MISMATCH'}
  $attrs=[uint32]$Metadata.Attributes;$tag=[uint32]$Metadata.Tag
  # OFFLINE, RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS: no network hydration permitted.
  if(($attrs -band 0x00441000) -ne 0){throw 'P6_PATH_NOT_HYDRATED'}
  if(($attrs -band 0x400) -ne 0){
    $cloudBase=[uint32]2415919130 # 0x9000001a, Microsoft non-name-surrogate CLOUD.
    $cloudMask=[uint32]4294905855 # 0xffff0fff; only documented CLOUD_1..CLOUD_F variant bits.
    if(-not $AllowCloud -or ($tag -band $cloudMask) -ne $cloudBase){throw 'P6_PATH_REPARSE_DENIED'}
  } elseif($tag -ne 0){throw 'P6_PATH_TAG_WITHOUT_REPARSE'}
}
function Assert-P6LocalHydratedPath([string]$Path,[scriptblock]$ReadMetadata={param($p)Get-P6PathMetadata $p}) {
  if(-not [IO.Path]::IsPathFullyQualified($Path) -or $Path -match '^\\\\' -or $Path -match '^[^:]+:.*:'){throw 'P6_PATH_FORM'}
  $full=[IO.Path]::GetFullPath($Path)
  $oneDrive='C:\Users\JVPAN\OneDrive'
  $inTree=[string]::Equals($full,$oneDrive,[StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($oneDrive+'\',[StringComparison]::OrdinalIgnoreCase)
  # Walk top-down. Never open a child until every parent is proved nonredirecting.
  $parts=[Collections.Generic.List[string]]::new();$cursor=$full
  while($cursor){$parts.Add($cursor);$parent=[IO.Path]::GetDirectoryName($cursor);if($parent -ceq $cursor){break};$cursor=$parent}
  for($index=$parts.Count-1;$index -ge 0;$index--){
    $component=$parts[$index]
    $cloud=$inTree -and ([string]::Equals($component,$oneDrive,[StringComparison]::OrdinalIgnoreCase) -or $component.StartsWith($oneDrive+'\',[StringComparison]::OrdinalIgnoreCase))
    Assert-P6PathComponent $component (& $ReadMetadata $component) $cloud
  }
  return $full
}
