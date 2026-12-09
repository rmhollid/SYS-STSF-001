#!/usr/bin/env -S -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C python3 -I -S -B -X utf8
from __future__ import annotations
import importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
V=ROOT/"tools/STD-VALIDATE-001_v0.1.5/prg/PRG-VALIDATE-001_v0.1.26.py"
spec=importlib.util.spec_from_file_location("stsf_validator_numeric",V); m=importlib.util.module_from_spec(spec); assert spec and spec.loader; spec.loader.exec_module(m)
checks=[]
def add(name,ok,detail=None): checks.append({"check":name,"status":"PASS" if ok else "FAIL","detail":detail})
std=(ROOT/"std/STD-STSF-004_v7.8.23_reconstructed.txt").read_text(encoding="utf-8")
tool_std=(ROOT/"tools/STD-VALIDATE-001_v0.1.5/std/STD-STSF-004_v7.8.23_reconstructed.txt").read_text(encoding="utf-8")
add("root_standard_numeric_minimums_complete",m._numeric_domain_standard_conforms(std))
add("tool_standard_numeric_minimums_complete",m._numeric_domain_standard_conforms(tool_std))
add("severity_counts_zero_valid",m._defect_severity_counts_conform({"CRITICAL":0,"MAJOR":0,"MINOR":0,"INFORMATIONAL":0}))
add("severity_counts_negative_invalid",not m._defect_severity_counts_conform({"CRITICAL":-1,"MAJOR":0,"MINOR":0,"INFORMATIONAL":0}))
add("summary_count_one_valid",m._defect_location_summary_entry_conforms({"location":"/metadata/A","highest_severity":"MAJOR","count":1}))
add("summary_count_zero_invalid",not m._defect_location_summary_entry_conforms({"location":"/metadata/A","highest_severity":"MAJOR","count":0}))
add("canonical_stream_zero_length_valid",m._canonical_stream_descriptor_numeric_domain_conforms({"byte_length":0}))
add("canonical_stream_negative_length_invalid",not m._canonical_stream_descriptor_numeric_domain_conforms({"byte_length":-1}))
add("generated_artifact_negative_length_invalid",not m._generated_artifact_numeric_domain_conforms({"byte_length":-1}))
add("canonical_section_zero_ordinal_invalid",not m.canonical_section_entry_conforms({"section_name":"DOCUMENT_METADATA","section_ordinal":0,"normalized_body":"","subsections":[]},"DOCUMENT_METADATA",1))
add("parsed_section_zero_line_invalid",not m._parsed_top_level_section_entry_numeric_domain_conforms({"start_line":0,"end_line":1}))
add("parsed_section_reverse_range_invalid",not m._parsed_top_level_section_entry_numeric_domain_conforms({"start_line":2,"end_line":1}))
add("parsed_subsection_zero_line_invalid",not m._parsed_subsection_header_numeric_domain_conforms({"start_line":0}))
add("record_candidate_zero_line_invalid",not m._extracted_record_candidate_numeric_domain_conforms({"source_start_line":0,"source_end_line":1}))
add("record_candidate_reverse_range_invalid",not m._extracted_record_candidate_numeric_domain_conforms({"source_start_line":2,"source_end_line":1}))
result={"package":"SYS-STSF-001_v0.1.51","scope":"numeric lower bounds for counts ordinals lengths and source lines","status":"PASS" if all(c["status"]=="PASS" for c in checks) else "FAIL","check_count":len(checks),"checks":checks}
print(json.dumps(result,indent=2)); raise SystemExit(0 if result["status"]=="PASS" else 1)
