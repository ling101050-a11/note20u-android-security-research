// Queue an AIO fsync request: aio_fsync() does INIT_WORK + schedule_work()
// directly on the current CPU's bound system_wq pool.
#define _GNU_SOURCE
#include <linux/aio_abi.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <fcntl.h>
#include <sched.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
int main(void){
 cpu_set_t set; CPU_ZERO(&set); CPU_SET(0,&set);
 int ar=sched_setaffinity(0,sizeof(set),&set); dprintf(2,"aff=%d cpu=%d\n",ar,sched_getcpu());
 int fd=open("/data/local/tmp/wqroot.log",O_RDONLY);
 if(fd<0){dprintf(2,"open errno=%d %s\n",errno,strerror(errno));return 1;}
 aio_context_t ctx=0;
 long r=syscall(__NR_io_setup,16,&ctx); dprintf(2,"io_setup r=%ld ctx=%llx errno=%d\n",r,(unsigned long long)ctx,errno);
 if(r<0)return 2;
 struct iocb cb; memset(&cb,0,sizeof cb);
 cb.aio_fildes=fd; cb.aio_lio_opcode=IOCB_CMD_FSYNC; cb.aio_data=0x4141;
 struct iocb *cbs[1]={&cb};
 r=syscall(__NR_io_submit,ctx,1,cbs); dprintf(2,"io_submit r=%ld errno=%d\n",r,errno);
 struct io_event ev; struct timespec ts={5,0};
 r=syscall(__NR_io_getevents,ctx,1,1,&ev,&ts); dprintf(2,"io_getevents r=%ld errno=%d res=%lld\n",r,errno,(long long)ev.res);
 sleep(2);
 return 0;
}
