// WinScan rules v1.0.0. Heuristics require investigation; they are not malware signatures.
import "pe"
import "math"
rule WinScan_Harmless_Demo : test {
 meta:
  kind = "test"
  description = "Harmless marker for testing the rules integration"
  version = "1.0.0"
 strings:
  $marker = "WINSCAN_DEMO_RULE_2026_"
 condition:
  filesize < 1024 and $marker
}
rule PE_WritableExecutable_HighEntropy : heuristic {
 meta:
  kind = "heuristic"
  description = "PE section is writable, executable and has high entropy; packing is one possible explanation"
  version = "1.0.0"
 condition:
  pe.is_pe and for any s in pe.sections : (
   s.raw_data_size >= 4096 and
   s.characteristics & pe.SECTION_MEM_WRITE != 0 and
   s.characteristics & pe.SECTION_MEM_EXECUTE != 0 and
   s.raw_data_offset + s.raw_data_size <= filesize and
   math.entropy(s.raw_data_offset,s.raw_data_size)>7.4
  )
}
rule PE_RemoteProcess_Imports : heuristic {
 meta:
  kind = "heuristic"
  description = "Combination of remote-process memory and thread APIs; legitimate tools may also match"
  version = "1.0.0"
 condition:
  pe.is_pe and pe.imports(/kernel32\.dll/i, /^WriteProcessMemory$/) and
  pe.imports(/kernel32\.dll/i, /^VirtualAllocEx$/) and
  pe.imports(/kernel32\.dll/i, /^CreateRemoteThread(Ex)?$/)
}
