#!/usr/bin/env python3
import json, pathlib, subprocess
p=pathlib.Path('internal/ascon/ascon.go'); original=p.read_text()
mutants={
'big_endian_words': [('binary.LittleEndian','binary.BigEndian')],
'prestandard_iv': [('iv        = uint64(0x00001000808c0001)','iv        = uint64(0x80800c0800000000)')],
'old_padding_bit': [('uint64(1) << (8 * (len(in) % 8))','uint64(0x80) << (56 - 8*(len(in)%8))')],
'old_domain_separation': [('uint64(0x80) << 56','uint64(1)')],
'omit_domain_separation': [('s[4] ^= uint64(0x80) << 56','_ = s[4]')],
'ad_exact_block_off_by_one': [('for len(ad) >= rate {','for len(ad) > rate {')],
'text_exact_block_off_by_one': [('for len(in) >= rate {','for len(in) > rate {')],
'wrong_intermediate_rounds': [('permB     = 8','permB     = 6')],
'omit_init_key_xor_k0': [('s[3] ^= a.key[0]\n\ts[4] ^= a.key[1]','_ = a.key[0]\n\ts[4] ^= a.key[1]')],
'omit_init_key_xor_k1': [('s[3] ^= a.key[0]\n\ts[4] ^= a.key[1]','s[3] ^= a.key[0]\n\t_ = a.key[1]')],
'wrong_final_key_lane': [('s[2] ^= a.key[0]\n\ts[3] ^= a.key[1]','s[1] ^= a.key[0]\n\ts[3] ^= a.key[1]')],
'omit_final_tag_key_xors': [('s[3] ^= a.key[0]\n\ts[4] ^= a.key[1]\n\tbinary.LittleEndian.PutUint64(tag[:8], s[3])','_ = a.key[0]\n\t_ = a.key[1]\n\tbinary.LittleEndian.PutUint64(tag[:8], s[3])')],
'no_message_padding': [('s[len(in)/8] ^= uint64(1) << (8 * (len(in) % 8))\n}\n\nfunc (a *Cipher) finalize','_ = s[len(in)/8]\n}\n\nfunc (a *Cipher) finalize')],
'wrong_partial_decrypt_state': [('if !encrypt {\n\t\t\tinsert = b\n\t\t}','if !encrypt {\n\t\t\tinsert = outByte\n\t\t}')],
'wrong_full_decrypt_state': [('s[i/8] = w','s[i/8] ^= w')],
'tag_checks_only_first_half': [('subtle.ConstantTimeCompare(gotTag, wantTag[:])','subtle.ConstantTimeCompare(gotTag[:8], wantTag[:8])')],
'omit_round_constants': [('x2 ^= uint64((0xf-i)<<4 | i)','x2 ^= uint64(0)')],
'wrong_x0_rotation': [('bits.RotateLeft64(x0, -19)','bits.RotateLeft64(x0, -18)')],
}
results=[]
baseline_count=json.loads(pathlib.Path('testvectors/baseline.json').read_text())['numberOfTests']
try:
 for name,repls in mutants.items():
  s=original
  for old,new in repls:
   if old not in s: raise SystemExit(f'{name}: pattern missing: {old!r}')
   s=s.replace(old,new)
  p.write_text(s)
  row={'mutant':name}
  for suite,args in [('baseline',['-max',str(baseline_count)]),('targeted',['-min',str(baseline_count+1)])]:
   try:r=subprocess.run(['go','run','./cmd/checkvectors',*args],capture_output=True,text=True,timeout=20)
   except subprocess.TimeoutExpired: row[suite]='TIMEOUT';continue
   out=(r.stdout+r.stderr).strip().splitlines()
   killed=next((line for line in out if line.startswith('KILLED ')),None)
   row[suite]=killed or (out[-1] if out else f'EXIT {r.returncode}')
  results.append(row);print(row)
finally:p.write_text(original)
pathlib.Path('mutation-results/manual-mutants.json').write_text(json.dumps(results,indent=2)+'\n')
