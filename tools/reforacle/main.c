#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto_aead.h"
#include "api.h"

static unsigned char *unhex(const char *s, unsigned long long *n) {
  size_t len = strlen(s); if (len % 2) return NULL; *n = len/2;
  unsigned char *p = calloc(*n ? *n : 1, 1);
  for (size_t i=0;i<len;i+=2) { unsigned x; if (sscanf(s+i, "%2x", &x)!=1) exit(2); p[i/2]=(unsigned char)x; }
  return p;
}
int main(int argc, char **argv) {
  if (argc != 5) { fprintf(stderr,"usage: %s KEY NONCE AD MSG\n",argv[0]); return 2; }
  unsigned long long kl,nl,al,ml,cl=0;
  unsigned char *k=unhex(argv[1],&kl),*n=unhex(argv[2],&nl),*ad=unhex(argv[3],&al),*m=unhex(argv[4],&ml);
  if (kl!=CRYPTO_KEYBYTES || nl!=CRYPTO_NPUBBYTES) return 2;
  unsigned char *c=calloc(ml+CRYPTO_ABYTES,1);
  if (crypto_aead_encrypt(c,&cl,m,ml,ad,al,NULL,n,k)!=0) return 1;
  for (unsigned long long i=0;i<cl;i++) printf("%02x",c[i]); puts("");
  free(k);free(n);free(ad);free(m);free(c); return 0;
}
