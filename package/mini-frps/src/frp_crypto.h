/* frp_crypto.h - minimal SHA-256 / HMAC / HKDF / AES-256-GCM / base64
 * for the frp v2 control channel.  C99, no dependencies.
 */
#ifndef FRP_CRYPTO_H
#define FRP_CRYPTO_H
#include <stdint.h>
#include <string.h>

/* ---------------- SHA-256 ---------------- */
typedef struct { uint32_t h[8]; uint64_t total; unsigned char b[64]; int bl; } SHA256Ctx;
static const uint32_t SHA256_K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static uint32_t ror32(uint32_t v,int n){ return (v>>n)|(v<<(32-n)); }
static void sha256_block(SHA256Ctx *c, const unsigned char *p){
    uint32_t w[64],a,b,cc,d,e,f,g,h,t1,t2; int i;
    for(i=0;i<16;i++) w[i]=((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for(i=16;i<64;i++){ uint32_t s0=ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
    for(i=0;i<64;i++){
        uint32_t S1=ror32(e,6)^ror32(e,11)^ror32(e,25);
        uint32_t ch=(e&f)^((~e)&g);
        t1=h+S1+ch+SHA256_K[i]+w[i];
        uint32_t S0=ror32(a,2)^ror32(a,13)^ror32(a,22);
        uint32_t maj=(a&b)^(a&cc)^(b&cc);
        t2=S0+maj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void sha256_init(SHA256Ctx *c){
    c->h[0]=0x6a09e667;c->h[1]=0xbb67ae85;c->h[2]=0x3c6ef372;c->h[3]=0xa54ff53a;
    c->h[4]=0x510e527f;c->h[5]=0x9b05688c;c->h[6]=0x1f83d9ab;c->h[7]=0x5be0cd19;
    c->total=0;c->bl=0;
}
static void sha256_update(SHA256Ctx *c,const void *vp,int n){
    const unsigned char *p=(const unsigned char*)vp;
    c->total+=(uint64_t)n;
    while(n){
        int t=64-c->bl; if(t>n)t=n;
        memcpy(c->b+c->bl,p,t); c->bl+=t; p+=t; n-=t;
        if(c->bl==64){ sha256_block(c,c->b); c->bl=0; }
    }
}
static void sha256_final(SHA256Ctx *c,unsigned char out[32]){
    uint64_t bits=c->total*8; int i; unsigned char p=0x80, z=0;
    sha256_update(c,&p,1);
    while(c->bl!=56) sha256_update(c,&z,1);
    for(i=7;i>=0;i--){ unsigned char x=(unsigned char)(bits>>(8*i)); sha256_update(c,&x,1); }
    for(i=0;i<8;i++){ out[i*4]=(unsigned char)(c->h[i]>>24);out[i*4+1]=(unsigned char)(c->h[i]>>16);
        out[i*4+2]=(unsigned char)(c->h[i]>>8);out[i*4+3]=(unsigned char)c->h[i]; }
}

/* ---------------- HMAC-SHA256 / HKDF ---------------- */
static void hmac_sha256(const unsigned char *key,int keylen,const unsigned char *msg,int msglen,unsigned char out[32]){
    unsigned char k[64],ipad[64],opad[64],inner[32]; SHA256Ctx c; int i;
    memset(k,0,64); if(keylen>64){ sha256_init(&c); sha256_update(&c,key,keylen); sha256_final(&c,k); keylen=32; }
    else memcpy(k,key,keylen);
    for(i=0;i<64;i++){ ipad[i]=k[i]^0x36; opad[i]=k[i]^0x5c; }
    sha256_init(&c); sha256_update(&c,ipad,64); sha256_update(&c,msg,msglen); sha256_final(&c,inner);
    sha256_init(&c); sha256_update(&c,opad,64); sha256_update(&c,inner,32); sha256_final(&c,out);
}
/* RFC 5869, one 32-byte output block is enough for frp */
static void hkdf_sha256(const unsigned char *ikm,int ikm_len,const unsigned char *salt,int salt_len,
                        const unsigned char *info,int info_len,unsigned char out[32]){
    unsigned char prk[32],t[96]; int n=0;
    hmac_sha256(salt,salt_len,ikm,ikm_len,prk);
    memcpy(t,info,info_len); t[info_len]=1; n=info_len+1;
    hmac_sha256(prk,32,t,n,out);
}

/* ---------------- base64 ---------------- */
static const char b64tab[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static int b64_encode(const unsigned char *in,int n,char *out){
    int i=0,o=0; while(i+2<n){ unsigned int v=(in[i]<<16)|(in[i+1]<<8)|in[i+2];
        out[o++]=b64tab[(v>>18)&63];out[o++]=b64tab[(v>>12)&63];out[o++]=b64tab[(v>>6)&63];out[o++]=b64tab[v&63];i+=3; }
    if(n-i==1){ unsigned int v=in[i]<<16; out[o++]=b64tab[(v>>18)&63];out[o++]=b64tab[(v>>12)&63];out[o++]='=';out[o++]='='; }
    else if(n-i==2){ unsigned int v=(in[i]<<16)|(in[i+1]<<8); out[o++]=b64tab[(v>>18)&63];out[o++]=b64tab[(v>>12)&63];out[o++]=b64tab[(v>>6)&63];out[o++]='='; }
    out[o]=0; return o;
}
static int b64val(char c){
    if(c>='A'&&c<='Z')return c-'A'; if(c>='a'&&c<='z')return c-'a'+26;
    if(c>='0'&&c<='9')return c-'0'+52; if(c=='+')return 62; if(c=='/')return 63; return -1;
}
static int b64_decode(const char *in,unsigned char *out){
    int i=0,o=0; while(in[i]&&in[i]!='='){
        int a=b64val(in[i]),b=b64val(in[i+1]),c=in[i+2]&&in[i+2]!='='?b64val(in[i+2]):-1,d=in[i+3]&&in[i+3]!='='?b64val(in[i+3]):-1;
        if(a<0||b<0)break;
        out[o++]=(unsigned char)((a<<2)|(b>>4));
        if(c>=0) out[o++]= (unsigned char)((b<<4)|(c>>2));
        if(d>=0) out[o++]= (unsigned char)((c<<6)|d);
        i+=4; if(!in[i]||in[i]=='=')break;
    }
    return o;
}

/* ---------------- AES-256 ---------------- */
static const unsigned char SBOX[256]={
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
#define xtime(x) (unsigned char)(((x)<<1)^(((x)&0x80)?0x1b:0))
typedef struct { unsigned char rk[240]; } AES256;
static void aes256_init(AES256 *a,const unsigned char key[32]){
    int i,j; unsigned char t[4],rcon=1;
    memcpy(a->rk,key,32);
    for(i=8;i<60;i++){
        memcpy(t,a->rk+(i-1)*4,4);
        if(i%8==0){ unsigned char x=t[0]; t[0]=(unsigned char)(SBOX[t[1]]^rcon); t[1]=SBOX[t[2]]; t[2]=SBOX[t[3]];t[3]=SBOX[x]; rcon=xtime(rcon); }
        else if(i%8==4){ for(j=0;j<4;j++) t[j]=SBOX[t[j]]; }
        for(j=0;j<4;j++) a->rk[i*4+j]=(unsigned char)(a->rk[(i-8)*4+j]^t[j]);
    }
}
static void aes256_enc(const AES256 *a,const unsigned char in[16],unsigned char out[16]){
    unsigned char s[16]; int i,r,c; memcpy(s,in,16);
    for(i=0;i<16;i++) s[i]^=a->rk[i];
    for(r=1;r<=14;r++){
        for(i=0;i<16;i++) s[i]=SBOX[s[i]];
        { unsigned char t[16]; for(i=0;i<4;i++)for(c=0;c<4;c++) t[c*4+i]=s[((i+c)%4)*4+i]; memcpy(s,t,16); }
        if(r!=14) for(c=0;c<4;c++){ unsigned char *p=s+c*4,x=p[0],y=p[1],z=p[2],w=p[3];
            p[0]=(unsigned char)(xtime(x)^(xtime(y)^y)^z^w);
            p[1]=(unsigned char)(x^xtime(y)^(xtime(z)^z)^w);
            p[2]=(unsigned char)(x^y^xtime(z)^(xtime(w)^w));
            p[3]=(unsigned char)((xtime(x)^x)^y^z^xtime(w)); }
        for(i=0;i<16;i++) s[i]^=a->rk[r*16+i];
    }
    memcpy(out,s,16);
}

/* ---------------- AES-256-GCM ---------------- */
typedef struct { AES256 aes; unsigned char H[16]; } GCM256;
static void gcm_init(GCM256 *g,const unsigned char key[32]){
    unsigned char z[16]; memset(z,0,16); aes256_init(&g->aes,key); aes256_enc(&g->aes,z,g->H);
}
static void ghash_mul(const unsigned char x[16],const unsigned char y[16],unsigned char out[16]){
    unsigned char v[16],z[16]; int i,j; memset(z,0,16); memcpy(v,y,16);
    for(i=0;i<128;i++){
        if(x[i/8]&(0x80>>(i%8))) for(j=0;j<16;j++) z[j]^=v[j];
        { unsigned char lsb=v[15]&1; for(j=15;j>0;j--) v[j]=(unsigned char)((v[j]>>1)|(v[j-1]<<7)); v[0]>>=1;
          if(lsb) v[0]^=0xe1; }
    }
    memcpy(out,z,16);
}
static void ghash(const GCM256 *g,const unsigned char *aad,int aadlen,const unsigned char *ct,int ctlen,unsigned char out[16]){
    unsigned char y[16],blk[16]; int i,j,n; memset(y,0,16);
    for(i=0;i<aadlen;i+=16){ memset(blk,0,16); n=aadlen-i<16?aadlen-i:16; memcpy(blk,aad+i,n);
        for(j=0;j<16;j++) y[j]^=blk[j]; ghash_mul(y,g->H,y); }
    for(i=0;i<ctlen;i+=16){ memset(blk,0,16); n=ctlen-i<16?ctlen-i:16; memcpy(blk,ct+i,n);
        for(j=0;j<16;j++) y[j]^=blk[j]; ghash_mul(y,g->H,y); }
    { unsigned char lb[16]; memset(lb,0,16);
      uint64_t ab=(uint64_t)aadlen*8, cb=(uint64_t)ctlen*8;
      for(j=0;j<8;j++){ lb[j]=(unsigned char)(ab>>(8*(7-j))); lb[8+j]=(unsigned char)(cb>>(8*(7-j))); }
      for(j=0;j<16;j++) y[j]^=lb[j]; ghash_mul(y,g->H,y); }
    memcpy(out,y,16);
}
static void gcm_ctr(const GCM256 *g,const unsigned char nonce[12],const unsigned char *in,int n,unsigned char *out){
    unsigned char j[16],ks[16]; int i,k; memcpy(j,nonce,12); j[12]=0;j[13]=0;j[14]=0;j[15]=1;
    for(i=0;i<n;i+=16){
        for(k=15;k>=12;k--) if(++j[k]) break; /* inc32 */
        aes256_enc(&g->aes,j,ks);
        for(k=0;k<16&&i+k<n;k++) out[i+k]=(unsigned char)(in[i+k]^ks[k]);
    }
}
static void gcm_seal(const GCM256 *g,const unsigned char nonce[12],const unsigned char *aad,int aadlen,
                     const unsigned char *pt,int ptlen,unsigned char *ct,unsigned char tag[16]){
    unsigned char j[16],s[16],ek[16]; int i;
    gcm_ctr(g,nonce,pt,ptlen,ct);
    ghash(g,aad,aadlen,ct,ptlen,s);
    memcpy(j,nonce,12);j[12]=0;j[13]=0;j[14]=0;j[15]=1; aes256_enc(&g->aes,j,ek);
    for(i=0;i<16;i++) tag[i]=(unsigned char)(s[i]^ek[i]);
}
static int gcm_open(const GCM256 *g,const unsigned char nonce[12],const unsigned char *aad,int aadlen,
                    const unsigned char *ct,int ctlen,const unsigned char tag[16],unsigned char *pt){
    unsigned char j[16],s[16],ek[16]; int i; unsigned char diff=0;
    ghash(g,aad,aadlen,ct,ctlen,s);
    memcpy(j,nonce,12);j[12]=0;j[13]=0;j[14]=0;j[15]=1; aes256_enc(&g->aes,j,ek);
    for(i=0;i<16;i++) diff|=s[i]^ek[i]^tag[i];
    if(diff) return -1;
    gcm_ctr(g,nonce,ct,ctlen,pt);
    return 0;
}

/* ---------------- self test ---------------- */
#ifdef FRP_CRYPTO_TEST
#include <stdio.h>
int main(void){
    SHA256Ctx c; unsigned char d[32]; char hx[65]; int i;
    unsigned char hm[32],hk[32],tag[16],ct[16],pt[16];
    const unsigned char key[32]={0},nonce[12]={0};
    const unsigned char ikm[22]={0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b};
    unsigned char salt[13],info[10]; GCM256 g;
    sha256_init(&c);sha256_update(&c,"abc",3);sha256_final(&c,d);
    for(i=0;i<32;i++)sprintf(hx+i*2,"%02x",d[i]);
    printf("sha256(abc)=%s\n",hx);
    memset(salt,0,13);for(i=0;i<13;i++)salt[i]=(unsigned char)i;
    for(i=0;i<10;i++)info[i]=(unsigned char)(0xf0+i);
    hkdf_sha256(ikm,22,salt,13,info,10,hk);
    for(i=0;i<32;i++)sprintf(hx+i*2,"%02x",hk[i]);
    printf("hkdf=%s\n",hx);
    gcm_init(&g,key); gcm_seal(&g,nonce,NULL,0,NULL,0,ct,tag);
    for(i=0;i<16;i++)sprintf(hx+i*2,"%02x",tag[i]);
    printf("gcm_empty_tag=%s\n",hx);
    gcm_seal(&g,nonce,(const unsigned char*)"aad",3,(const unsigned char*)"hello",5,ct,tag);
    printf("gcm_open=%d pt=%.*s\n",gcm_open(&g,nonce,(const unsigned char*)"aad",3,ct,5,tag,pt),5,pt);
    return 0;
}
#endif
#endif
