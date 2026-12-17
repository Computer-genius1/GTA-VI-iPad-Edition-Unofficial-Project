#!/usr/bin/env python3
"""Fail-closed x86-64 instruction-length decoder for static compatibility triage."""
from __future__ import annotations
from dataclasses import dataclass

class DecodeError(ValueError):
    pass

@dataclass(frozen=True)
class Instruction:
    offset: int
    size: int
    opcode: str
    category: str

_PREFIXES={0xF0,0xF2,0xF3,0x2E,0x36,0x3E,0x26,0x64,0x65,0x66,0x67}
_MOD1=(set(range(0x00,0x04))|{0x08,0x09,0x0A,0x0B,0x10,0x11,0x12,0x13,0x18,0x19,0x1A,0x1B,0x20,0x21,0x22,0x23,0x28,0x29,0x2A,0x2B,0x30,0x31,0x32,0x33,0x38,0x39,0x3A,0x3B,0x63,0x69,0x6B,0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8A,0x8B,0x8D,0x8F,0xC0,0xC1,0xC6,0xC7,0xD0,0xD1,0xD2,0xD3,0xF6,0xF7,0xFE,0xFF})
_MOD2={0x18,0x1E,0x1F,*range(0x40,0x50),0x57,*range(0x50,0x60),0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x01,0x0D,0x6E,0x6F,0x7E,0x7F,0xAE,0xC7,0xA3,0xA5,0xAB,0xAD,0xAF,0xB0,0xB1,0xB3,0xB6,0xB7,0xB8,0xBB,0xBC,0xBD,0xBE,0xBF,0xC0,0xC1,0xE6}

def _need(data,pos,count,start):
    if pos<0 or pos+count>len(data): raise DecodeError(f"truncated instruction at +0x{start:X}")

def _modrm(data,pos,start,addr_override):
    _need(data,pos,1,start); m=data[pos]; mod,rm=m>>6,m&7; pos+=1
    if mod!=3 and rm==4:
        _need(data,pos,1,start); sib=data[pos]; pos+=1
        if mod==0 and (sib&7)==5: pos+=4
    elif mod==0 and rm==5: pos+=4
    if mod==1: pos+=1
    elif mod==2: pos+=4
    _need(data,pos,0,start)
    return pos,(m>>3)&7

def decode_one(data:bytes,offset:int=0)->Instruction:
    if offset<0 or offset>=len(data): raise DecodeError("offset outside input")
    start=pos=offset; op16=addr=False; rex=0
    while pos<len(data) and pos-start<15:
        b=data[pos]
        if b in _PREFIXES:
            op16|=b==0x66; addr|=b==0x67; rex=0; pos+=1
        elif 0x40<=b<=0x4F: rex=b; pos+=1
        else: break
    if pos>=len(data) or pos-start>=15: raise DecodeError(f"truncated/overlong prefixes at +0x{start:X}")
    op=data[pos]; pos+=1; name=f"op_{op:02x}"; cat="integer"; imm=0; has_mod=False
    if op==0x62:
        _need(data,pos,3,start); evex_map=data[pos]&0x07; pos+=3
        _need(data,pos,1,start); evex_opcode=data[pos]; pos+=1
        # EVEX maps 5 and 6 carry the newer FP16/AVX10 instruction families.
        if evex_map not in (1,2,3,5,6): raise DecodeError(f"unsupported EVEX opcode map {evex_map} at +0x{start:X}")
        has_mod=True; cat="simd"; name=f"evex{evex_map}_{evex_opcode:02x}"
        if evex_map==3 or (evex_map==1 and evex_opcode in (0x70,0x71,0x72,0x73,0xC2,0xC4,0xC5,0xC6)): imm=1
    elif op in (0xC4,0xC5):
        if op==0xC5:
            _need(data,pos,1,start); vex_map=1; pos+=1
        else:
            _need(data,pos,2,start); vex_map=data[pos]&0x1F; pos+=2
        _need(data,pos,1,start); vex_opcode=data[pos]; pos+=1
        if vex_map not in (1,2,3):
            raise DecodeError(f"unsupported VEX opcode map {vex_map} at +0x{start:X}")
        if vex_map==1 and vex_opcode==0x77:
            name="vzeroupper"; cat="simd"
        else:
            has_mod=True; cat="simd"; name=f"vex{vex_map}_{vex_opcode:02x}"
            if vex_map==3 or (vex_map==1 and vex_opcode in (0x70,0x71,0x72,0x73,0xC2,0xC4,0xC5,0xC6)):
                imm=1
    elif op==0x0F:
        _need(data,pos,1,start); op2=data[pos]; pos+=1
        if op2==0x05: name,cat="syscall","privileged"
        elif op2==0xA2: name="cpuid"
        elif 0xC8<=op2<=0xCF: name="bswap_reg"
        elif op2==0x0F: has_mod=True; imm=1; name="3dnow"
        elif op2==0x78: has_mod=True; imm=2; name="extrq_insertq"
        elif op2 in (0x71,0x72,0x73): has_mod=True; imm=1; name="shift_group"
        elif op2 in (0x38,0x3A):
            _need(data,pos,1,start); op3=data[pos]; pos+=1
            has_mod=True; name=f"0f_{op2:02x}_{op3:02x}"
            if op2==0x3A: imm=1
        elif op2==0x0B: name,cat="ud2","trap"
        elif op2==0x1E and pos<len(data) and data[pos]==0xFA: pos+=1; name="endbr64"
        elif op2 in _MOD2 or 0x90<=op2<=0x9F:
            has_mod=True
            name="nop_rm" if op2==0x1F else f"0f_{op2:02x}"
        elif 0x80<=op2<=0x8F: imm=4; name="jcc_near"; cat="branch"
        elif op2 in (0xBA,0xA4,0xAC): has_mod=True; imm=1; name=f"0f_{op2:02x}"
        else: raise DecodeError(f"unsupported 0F opcode 0x{op2:02X} at +0x{start:X}")
    elif op in _MOD1:
        has_mod=True
        if op in (0x69,0x81,0xC7): imm=2 if op16 else 4
        elif op in (0x6B,0x80,0x82,0x83,0xC0,0xC1,0xC6): imm=1
    elif 0x50<=op<=0x57: name,cat="push_reg","stack"
    elif 0x58<=op<=0x5F: name,cat="pop_reg","stack"
    elif op==0x68: imm=2 if op16 else 4; name,cat="push_imm","stack"
    elif op==0x6A: imm=1; name,cat="push_imm8","stack"
    elif 0x91<=op<=0x97: name="xchg_accumulator"
    elif op==0x8E: has_mod=True; name="mov_segment_register"
    elif op in (0xA1,0xA2): imm=8 if not addr else 4; name="mov_accumulator_moffs"
    elif op==0x90: name="nop"
    elif op in (0x98,0x99): name="convert_accumulator"
    elif op==0xC3: name,cat="ret","return"
    elif op==0xC2: imm=2; name,cat="ret_imm","return"
    elif op==0xCC: name,cat="int3","trap"
    elif op==0xCD: imm=1; name,cat="int_imm","trap"
    elif op==0xC9: name,cat="leave","stack"
    elif op==0xE8: imm=4; name,cat="call_rel32","call"
    elif op==0xE9: imm=4; name,cat="jmp_rel32","branch"
    elif op==0xEB: imm=1; name,cat="jmp_rel8","branch"
    elif 0x70<=op<=0x7F: imm=1; name,cat="jcc_short","branch"
    elif op==0xA8: imm=1; name="test_al_imm"
    elif op==0xA9: imm=2 if op16 else 4; name="test_eax_imm"
    elif 0xB8<=op<=0xBF: imm=8 if rex&8 else (2 if op16 else 4); name="mov_reg_imm"
    elif 0xB0<=op<=0xB7: imm=1; name="mov_reg8_imm"
    elif op in (0x04,0x0C,0x14,0x1C,0x24,0x2C,0x34,0x3C): imm=1; name="acc_imm8"
    elif op in (0x05,0x0D,0x15,0x1D,0x25,0x2D,0x35,0x3D): imm=2 if op16 else 4; name="acc_imm"
    elif op==0xC8: imm=3; name,cat="enter","stack"
    elif op in (0xA4,0xA5,0xAA,0xAB,0xAC,0xAD,0xA6,0xA7): name="string_op"
    elif op==0xF4: name,cat="hlt","privileged"
    else: raise DecodeError(f"unsupported opcode 0x{op:02X} at +0x{start:X}")
    reg=None
    if has_mod:
        pos,reg=_modrm(data,pos,start,addr)
        if op==0x0F and op2==0x1F and reg!=0:
            raise DecodeError(f"invalid 0F 1F opcode extension /{reg} at +0x{start:X}")
        if op==0xF6 and reg in (0,1): imm=1
        if op==0xF7 and reg in (0,1): imm=2 if op16 else 4
    _need(data,pos,imm,start); pos+=imm
    size=pos-start
    if size>15: raise DecodeError(f"instruction exceeds 15 bytes at +0x{start:X}")
    return Instruction(start,size,name,cat)

def decode_block(data:bytes,max_instructions:int=100000)->list[Instruction]:
    out=[]; cursor=0
    while cursor<len(data):
        if len(out)>=max_instructions: raise DecodeError("instruction-count limit exceeded")
        ins=decode_one(data,cursor); out.append(ins); cursor+=ins.size
    return out
