#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
int main(void){ int ok=0,mfail=0,gfail=0,pfail=0,sfail=0; char sn[128];
 for(int i=0;i<20;i++){ errno=0; int m=posix_openpt(O_RDWR|O_NOCTTY|O_CLOEXEC); if(m<0){mfail++; if(i<3) printf("open fail errno=%d %s\n",errno,strerror(errno)); continue;} errno=0; if(grantpt(m)){gfail++; if(i<3)printf("grant fail errno=%d %s\n",errno,strerror(errno));} errno=0; if(unlockpt(m)){pfail++; if(i<3)printf("unlock fail errno=%d\n",errno);} errno=0; if(ptsname_r(m,sn,sizeof sn)){pfail++; if(i<3)printf("ptsname fail errno=%d\n",errno);} else if(i<3) printf("slave=%s\n",sn); errno=0; int s=open(sn,O_RDWR|O_NOCTTY|O_CLOEXEC); if(s<0){sfail++; if(i<3)printf("slave open fail errno=%d %s\n",errno,strerror(errno));} else {ok++; close(s);} close(m); }
 printf("ok=%d mfail=%d gfail=%d pfail=%d sfail=%d\n",ok,mfail,gfail,pfail,sfail); return 0; }
