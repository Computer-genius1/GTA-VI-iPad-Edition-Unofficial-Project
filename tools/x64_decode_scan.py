#!/usr/bin/env python3
"""Static .pdata instruction-boundary coverage scan using the bounded decoder."""
from __future__ import annotations
import argparse, collections, json, struct
from pathlib import Path
from typing import Any
try:
    from .x64_instruction_decoder import DecodeError, decode_one
except ImportError:
    from x64_instruction_decoder import DecodeError, decode_one

class ScanError(ValueError):
    pass

_PREFIXES_LOCAL={0xF0,0xF2,0xF3,0x2E,0x36,0x3E,0x26,0x64,0x65,0x66,0x67}


def _is_indirect_jump(code: bytes, offset: int) -> bool:
    pos=offset
    while pos<len(code) and (code[pos] in _PREFIXES_LOCAL or 0x40<=code[pos]<=0x4f):
        pos+=1
    return pos+1<len(code) and code[pos]==0xff and ((code[pos+1]>>3)&7) in (4,5)


def scan_bytes(code: bytes, max_instructions: int = 100000) -> dict[str, Any]:
    cursor=0; count=0; opcodes=collections.Counter(); categories=collections.Counter()
    try:
        while cursor<len(code):
            if count>=max_instructions: raise DecodeError("instruction-count limit exceeded")
            ins=decode_one(code,cursor)
            opcodes[ins.opcode]+=1; categories[ins.category]+=1
            cursor+=ins.size; count+=1
    except DecodeError as error:
        return {"complete":False,"decoded_bytes":cursor,"total_bytes":len(code),
                "instruction_count":count,"first_unsupported_offset":cursor,
                "error":str(error),"opcode_counts":dict(opcodes),
                "category_counts":dict(categories)}
    return {"complete":True,"decoded_bytes":cursor,"total_bytes":len(code),
            "instruction_count":count,"first_unsupported_offset":None,
            "error":None,"opcode_counts":dict(opcodes),
            "category_counts":dict(categories)}


def scan_reachable_bytes(code: bytes, max_instructions: int = 100000) -> dict[str, Any]:
    """Decode direct-control-flow paths and avoid linear-sweeping embedded data.

    Direct calls continue at their return site; direct conditional branches
    enqueue both paths. Direct unconditional branches follow only their target.
    Returns and indirect jumps terminate the current path conservatively.

    Instruction byte ownership is tracked so a branch into the middle of an
    already-decoded instruction is rejected instead of silently decoding an
    overlapping stream. This still is not complete CFG recovery.
    """
    pending=[0]
    visited=set()
    byte_owner={}
    opcodes=collections.Counter()
    categories=collections.Counter()
    decoded_bytes=0
    count=0
    first_error=None
    error_offset=None
    external_branch_targets=[]
    direct_call_targets=[]
    external_call_targets=[]
    while pending:
        cursor=pending.pop()
        while 0 <= cursor < len(code):
            if cursor in visited:
                break
            if cursor in byte_owner:
                first_error=f"control-flow target overlaps instruction beginning at +0x{byte_owner[cursor]:X}"
                error_offset=cursor
                break
            if count >= max_instructions:
                first_error="instruction-count limit exceeded"
                error_offset=cursor
                break
            try:
                ins=decode_one(code,cursor)
            except DecodeError as error:
                first_error=str(error)
                error_offset=cursor
                break
            next_offset=cursor+ins.size
            overlap=next((position for position in range(cursor,next_offset) if position in byte_owner),None)
            if overlap is not None:
                first_error=f"instruction at +0x{cursor:X} overlaps instruction beginning at +0x{byte_owner[overlap]:X}"
                error_offset=cursor
                break
            visited.add(cursor)
            for position in range(cursor,next_offset):
                byte_owner[position]=cursor
            count+=1
            decoded_bytes+=ins.size
            opcodes[ins.opcode]+=1
            categories[ins.category]+=1
            if ins.opcode in ("ret","ret_imm","ud2","int3","hlt") or _is_indirect_jump(code,cursor):
                break
            if ins.opcode in ("call_rel32","jmp_rel8","jmp_rel32","jcc_short","jcc_near"):
                width=1 if ins.opcode in ("jmp_rel8","jcc_short") else 4
                displacement=int.from_bytes(code[next_offset-width:next_offset],"little",signed=True)
                target=next_offset+displacement
                if ins.opcode=="call_rel32":
                    if 0 <= target < len(code):
                        direct_call_targets.append(target)
                    else:
                        external_call_targets.append(target)
                else:
                    if 0 <= target < len(code):
                        if target not in visited:
                            pending.append(target)
                    else:
                        external_branch_targets.append(target)
                    if ins.opcode in ("jmp_rel8","jmp_rel32"):
                        break
            cursor=next_offset
        if first_error:
            break
    return {"complete":first_error is None,"decoded_bytes":decoded_bytes,
            "total_bytes":len(code),"unreachable_bytes":len(code)-decoded_bytes,
            "instruction_count":count,"first_unsupported_offset":error_offset,
            "error":first_error,"opcode_counts":dict(opcodes),
            "category_counts":dict(categories),
            "direct_call_targets":[hex(target) for target in direct_call_targets[:64]],
            "external_call_targets":[hex(target) for target in external_call_targets[:64]],
            "external_branch_targets":[hex(target) for target in external_branch_targets[:64]],
            "direct_call_target_count":len(direct_call_targets),
            "external_call_target_count":len(external_call_targets),
            "external_branch_target_count":len(external_branch_targets),
            "scan_mode":"reachable direct-control-flow paths"}


def scan_pe(path: str|Path, max_function_size: int=4096,
            max_records: int=1_000_000, control_flow: bool=False) -> dict[str,Any]:
    data=Path(path).read_bytes()
    def u16(o):
        if o<0 or o+2>len(data): raise ScanError("truncated PE structure")
        return struct.unpack_from("<H",data,o)[0]
    def u32(o):
        if o<0 or o+4>len(data): raise ScanError("truncated PE structure")
        return struct.unpack_from("<I",data,o)[0]
    if len(data)<0x40 or data[:2]!=b"MZ": raise ScanError("missing MZ signature")
    pe=u32(0x3c)
    if pe+24>len(data) or data[pe:pe+4]!=b"PE\0\0": raise ScanError("missing PE signature")
    machine,nsec,_,_,_,optsz,_=struct.unpack_from("<HHIIIHH",data,pe+4)
    opt=pe+24
    if machine!=0x8664 or u16(opt)!=0x20b: raise ScanError("requires AMD64 PE32+")
    if optsz<144 or u32(opt+108)<=3: raise ScanError("missing exception data directory")
    ex_rva,ex_size=struct.unpack_from("<II",data,opt+112+24)
    if not ex_rva or not ex_size or ex_size%12: raise ScanError("invalid exception directory")
    so=opt+optsz; sections=[]
    for i in range(nsec):
        o=so+i*40
        if o+40>len(data): raise ScanError("truncated section table")
        vs,va,rs,rp=struct.unpack_from("<IIII",data,o+8)
        flags=u32(o+36)
        sections.append((va,rs,rp,flags))
    def map_rva(rva,size):
        for va,rs,rp,flags in sections:
            if va<=rva and rva+size<=va+rs:
                off=rp+rva-va
                if off+size>len(data): break
                return off,flags
        raise ScanError(f"RVA 0x{rva:x} is not file-backed")
    table,_=map_rva(ex_rva,ex_size); records=ex_size//12
    if records>max_records: raise ScanError("runtime-function count exceeds configured limit")
    counts=collections.Counter(); failures=collections.Counter()
    opcode_totals=collections.Counter(); samples=[]; previous=-1
    for i in range(records):
        begin,end,unwind=struct.unpack_from("<III",data,table+i*12)
        if begin>=end or begin<previous: raise ScanError(f"invalid or unsorted .pdata record {i}")
        previous=begin; size=end-begin
        if size>max_function_size: counts["too_large"]+=1; continue
        try: off,flags=map_rva(begin,size)
        except ScanError: counts["not_file_backed"]+=1; continue
        if not flags&0x20000000: counts["not_executable"]+=1; continue
        scanner=scan_reachable_bytes if control_flow else scan_bytes
        result=scanner(data[off:off+size])
        if result["complete"]:
            counts["fully_decoded"]+=1; opcode_totals.update(result["opcode_counts"])
        else:
            counts["decode_stopped"]+=1
            reason=result["error"].split(" at +")[0]
            failures[reason]+=1
            if len(samples)<20:
                samples.append({"function_rva":hex(begin),"function_size":size,
                    "offset":result["first_unsupported_offset"],
                    "bytes":data[off+result["first_unsupported_offset"]:off+result["first_unsupported_offset"]+8].hex(" "),
                    "error":result["error"]})
    eligible=counts["fully_decoded"]+counts["decode_stopped"]
    return {"file":Path(path).name,"file_size":len(data),"runtime_function_records":records,
        "max_function_size":max_function_size,"eligible_functions":eligible,
        "results":dict(counts),"fully_decoded_percent":round(100*counts["fully_decoded"]/eligible,2) if eligible else 0,
        "top_unsupported_reasons":failures.most_common(30),
        "top_decoded_opcodes":opcode_totals.most_common(30),"unsupported_samples":samples,
        "scope":("reachable direct-control-flow boundary scan; indirect jumps terminate paths; not semantic validation, translation, or execution" if control_flow else "linear instruction-boundary coverage only; not semantic validation, translation, or execution")}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("executable",type=Path); p.add_argument("--max-function-size",type=int,default=4096)
    p.add_argument("--output",type=Path); p.add_argument("--control-flow",action="store_true",help="follow direct branches and skip bytes bypassed by direct jumps"); a=p.parse_args()
    try: result=scan_pe(a.executable,a.max_function_size,control_flow=a.control_flow)
    except (OSError,ScanError) as e: p.exit(2,f"decode scan refused: {e}\n")
    rendered=json.dumps(result,indent=2)
    if a.output: a.output.write_text(rendered+"\n",encoding="utf-8")
    print(rendered); return 0
if __name__=="__main__": raise SystemExit(main())
