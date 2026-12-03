#include "lab.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(void) {
    puts("Usage: myapp [-s] <capture>");
    puts("");
    puts("  -s         print only the flow summary");
    puts("  <capture>  a pcap file of Ethernet frames");
}

int main(int argc,char **argv){
    int summary=0,option;
    while((option=getopt(argc,argv,"s"))!=-1){
        if(option=='s')summary=1;
        else{usage();return 1;}
    }
    if(argc==1){usage();return 0;}
    if(optind>=argc||optind!=argc-1){usage();return 1;}
    FILE *file=fopen(argv[optind],"rb");
    if(!file){fprintf(stderr,"Cannot read capture: %s\n",argv[optind]);return 2;}
    if(fseek(file,0,SEEK_END)!=0){fclose(file);return 2;} 
    long size=ftell(file); if(size<0||fseek(file,0,SEEK_SET)!=0){fclose(file);return 2;}
    uint8_t *data=malloc((size_t)size); if(!data){fclose(file);return 2;}
    if((size_t)size!=fread(data,1,(size_t)size,file)){free(data);fclose(file);return 2;}
    fclose(file);
    PcapStatus status=report_capture(data,(size_t)size,stdout,summary);
    free(data);
    if(status==PCAP_ERROR_PCAPNG){puts("pcapng file is not supported; save as pcap");return 2;}
    if(status!=PCAP_OK){puts("malformed pcap file");return 2;}
    return 0;
}
