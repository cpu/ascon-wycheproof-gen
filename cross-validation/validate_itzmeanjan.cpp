#include "ascon/aead/ascon_aead128.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <span>
#include <string>
#include <vector>

using ascon_aead128::ascon_aead128_status_t;

struct vector_t {
  unsigned tcid;
  bool expected_valid;
  std::vector<uint8_t> key, nonce, aad, msg, ct, tag;
};
struct outcome_t {
  bool status_ok = false;
  bool encryption_ct_ok = false;
  bool encryption_tag_ok = false;
  bool authenticated = false;
  bool plaintext_matches = false;
};

static std::vector<uint8_t> hex_decode(const std::string& s) {
  if (s.size() % 2) throw std::runtime_error("odd hex length");
  auto value=[](char c) -> uint8_t {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("non-hex character");
  };
  std::vector<uint8_t> out(s.size()/2);
  for (size_t i=0;i<out.size();++i) out[i]=(value(s[2*i])<<4)|value(s[2*i+1]);
  return out;
}

static vector_t parse_line(const std::string& line) {
  std::vector<std::string> f; std::stringstream ss(line); std::string x;
  while (std::getline(ss,x,'\t')) f.push_back(x);
  if (f.size()!=8) throw std::runtime_error("expected 8 TSV fields");
  vector_t v{static_cast<unsigned>(std::stoul(f[0])), f[1] == "valid",
             hex_decode(f[2]),hex_decode(f[3]),hex_decode(f[4]),hex_decode(f[5]),hex_decode(f[6]),hex_decode(f[7])};
  if (v.key.size()!=ascon_aead128::KEY_BYTE_LEN || v.nonce.size()!=ascon_aead128::NONCE_BYTE_LEN || v.tag.size()!=ascon_aead128::TAG_BYTE_LEN || v.ct.size()!=v.msg.size())
    throw std::runtime_error("invalid field length at tcId="+std::to_string(v.tcid));
  return v;
}

static bool absorb(ascon_aead128::ascon_aead128_t& h, const std::vector<uint8_t>& in, bool chunks) {
  if (!chunks || in.empty())
    return h.absorb_data(in) == ascon_aead128_status_t::absorbed_data;
  for (size_t i=0;i<in.size();++i)
    if (h.absorb_data(std::span<const uint8_t>(in.data()+i,1)) != ascon_aead128_status_t::absorbed_data) return false;
  return true;
}

static bool encrypt(ascon_aead128::ascon_aead128_t& h, const std::vector<uint8_t>& in, std::vector<uint8_t>& out, bool chunks) {
  if (!chunks || in.empty())
    return h.encrypt_plaintext(in,out) == ascon_aead128_status_t::encrypted_plaintext;
  for (size_t i=0;i<in.size();++i)
    if (h.encrypt_plaintext(std::span<const uint8_t>(in.data()+i,1),std::span<uint8_t>(out.data()+i,1)) != ascon_aead128_status_t::encrypted_plaintext) return false;
  return true;
}

static bool decrypt(ascon_aead128::ascon_aead128_t& h, const std::vector<uint8_t>& in, std::vector<uint8_t>& out, bool chunks) {
  if (!chunks || in.empty())
    return h.decrypt_ciphertext(in,out) == ascon_aead128_status_t::decrypted_ciphertext;
  for (size_t i=0;i<in.size();++i)
    if (h.decrypt_ciphertext(std::span<const uint8_t>(in.data()+i,1),std::span<uint8_t>(out.data()+i,1)) != ascon_aead128_status_t::decrypted_ciphertext) return false;
  return true;
}

static outcome_t run(const vector_t& v, bool chunks) {
  outcome_t o;
  auto key=std::span<const uint8_t,ascon_aead128::KEY_BYTE_LEN>(v.key);
  auto nonce=std::span<const uint8_t,ascon_aead128::NONCE_BYTE_LEN>(v.nonce);
  std::vector<uint8_t> computed_ct(v.msg.size());
  std::array<uint8_t,ascon_aead128::TAG_BYTE_LEN> computed_tag{};
  ascon_aead128::ascon_aead128_t enc(key,nonce);
  const bool enc_status=absorb(enc,v.aad,chunks) && enc.finalize_data()==ascon_aead128_status_t::finalized_data_absorption_phase && encrypt(enc,v.msg,computed_ct,chunks) && enc.finalize_encrypt(computed_tag)==ascon_aead128_status_t::finalized_encryption_phase;
  o.encryption_ct_ok=(computed_ct==v.ct);
  o.encryption_tag_ok=std::ranges::equal(computed_tag,v.tag);

  std::vector<uint8_t> recovered(v.ct.size());
  ascon_aead128::ascon_aead128_t dec(key,nonce);
  const bool dec_status=absorb(dec,v.aad,chunks) && dec.finalize_data()==ascon_aead128_status_t::finalized_data_absorption_phase && decrypt(dec,v.ct,recovered,chunks);
  const auto final=dec.finalize_decrypt(std::span<const uint8_t,ascon_aead128::TAG_BYTE_LEN>(v.tag));
  o.authenticated=(final==ascon_aead128_status_t::decryption_success_as_tag_matches);
  o.status_ok=enc_status && dec_status && (final==ascon_aead128_status_t::decryption_success_as_tag_matches || final==ascon_aead128_status_t::decryption_failure_due_to_tag_mismatch);
  o.plaintext_matches=(recovered==v.msg);
  return o;
}

struct counts_t { unsigned all=0, valid=0, invalid=0, enc_pair_match=0, invalid_enc_pair_match=0, auth_expected=0, valid_pt_match=0, invalid_pt_exposed=0, status_bad=0, discrepancies=0; };
static void tally(const vector_t& v,const outcome_t& o,counts_t& c, const char* mode) {
  ++c.all; v.expected_valid ? ++c.valid : ++c.invalid;
  const bool enc_pair=o.encryption_ct_ok && o.encryption_tag_ok;
  const bool auth_expected=o.authenticated==v.expected_valid;
  if(enc_pair) { ++c.enc_pair_match; if (!v.expected_valid) ++c.invalid_enc_pair_match; }
  if(auth_expected) ++c.auth_expected;
  if(v.expected_valid && o.plaintext_matches) ++c.valid_pt_match;
  if(!v.expected_valid && o.plaintext_matches) ++c.invalid_pt_exposed;
  if(!o.status_ok) ++c.status_bad;
  const bool pass=o.status_ok && auth_expected && (!v.expected_valid || (enc_pair && o.plaintext_matches));
  if(!pass) { ++c.discrepancies; std::cout<<"DISCREPANCY mode="<<mode<<" tcId="<<v.tcid<<" expected="<<(v.expected_valid?"valid":"invalid")<<" status="<<o.status_ok<<" enc_ct="<<o.encryption_ct_ok<<" enc_tag="<<o.encryption_tag_ok<<" authenticated="<<o.authenticated<<" plaintext_matches="<<o.plaintext_matches<<"\n"; }
}
static void print(const char* mode,const counts_t& c) {
  std::cout<<"SUMMARY mode="<<mode<<" total="<<c.all<<" valid="<<c.valid<<" invalid="<<c.invalid<<" status_bad="<<c.status_bad<<" auth_expected="<<c.auth_expected<<"/"<<c.all<<" encrypt_pair_match_total="<<c.enc_pair_match<<"/"<<c.all<<" valid_encrypt_pair_match="<<(c.enc_pair_match-c.invalid_enc_pair_match)<<"/"<<c.valid<<" invalid_encrypt_pair_match="<<c.invalid_enc_pair_match<<"/"<<c.invalid<<" valid_plaintext_match="<<c.valid_pt_match<<"/"<<c.valid<<" invalid_plaintext_matches_but_unauthenticated="<<c.invalid_pt_exposed<<"/"<<c.invalid<<" discrepancies="<<c.discrepancies<<"\n";
}
int main(int argc,char**argv) {
  if(argc!=2) { std::cerr<<"usage: "<<argv[0]<<" vectors.tsv\n"; return 2; }
  std::ifstream f(argv[1]); if(!f) { std::cerr<<"cannot open input\n"; return 2; }
  counts_t one, bytewise; std::string line;
  try { while(std::getline(f,line)) { if(line.empty()) continue; vector_t v=parse_line(line); tally(v,run(v,false),one,"one-shot"); tally(v,run(v,true),bytewise,"bytewise"); } }
  catch(const std::exception& e) { std::cerr<<"adapter error: "<<e.what()<<"\n"; return 2; }
  print("one-shot",one); print("bytewise",bytewise);
  return (one.discrepancies || bytewise.discrepancies || one.all == 0 || one.all != bytewise.all) ? 1 : 0;
}
