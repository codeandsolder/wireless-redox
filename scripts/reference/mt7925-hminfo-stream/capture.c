// SPDX-License-Identifier: GPL-2.0-only
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static volatile sig_atomic_t done;
static void stop(int sig) { (void)sig; done=1; }
struct stats { uint64_t seen, emitted, payload_bytes, invalid, read_errors, output_errors; };
static int save(void *context, void *data, size_t size) {
    FILE *f=context;
    uint32_t n=(uint32_t)size;
    return fwrite(&n,4,1,f)==1 && fwrite(data,size,1,f)==1 ? 0 : -EIO;
}
int main(int argc,char **argv) {
    if (argc!=3) return 2;
    struct bpf_object *obj=bpf_object__open_file(argv[1],NULL);
    if (libbpf_get_error(obj) || bpf_object__load(obj)) return 1;
    FILE *file=fopen(argv[2],"wb");
    if (!file) return 1;
    struct ring_buffer *buffer=ring_buffer__new(bpf_object__find_map_fd_by_name(obj,"packets"),save,file,NULL);
    if (!buffer) return 1;
    struct bpf_link *links[4]={0};
    struct bpf_program *program;
    int attached=0;
    bpf_object__for_each_program(program,obj) {
        if(attached==4) return 1;
        links[attached]=bpf_program__attach(program);
        if(libbpf_get_error(links[attached])) return 1;
        attached++;
    }
    if(attached!=4) return 1;
    signal(SIGINT,stop); signal(SIGTERM,stop);
    puts("READY"); fflush(stdout);
    int rc=0;
    while (!done) {
        int result=ring_buffer__poll(buffer,100);
        if (result<0 && result!=-EINTR) { rc=1; break; }
    }
    for(int i=0;i<attached;i++) bpf_link__destroy(links[i]);
    int result;
    while ((result=ring_buffer__consume(buffer))>0) {}
    if (result<0) rc=1;
    int cpus=libbpf_num_possible_cpus();
    if (cpus<=0) return 1;
    struct stats *all=calloc((size_t)cpus,sizeof(*all));
    for(unsigned key=0;key<3;key++) {
        struct stats total={0};
        if (!all || bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(obj,"counts"),&key,all)) {rc=1;break;}
        for(int i=0;i<cpus;i++) {
            total.seen+=all[i].seen;
            total.emitted+=all[i].emitted;
            total.payload_bytes+=all[i].payload_bytes;
            total.invalid+=all[i].invalid;
            total.read_errors+=all[i].read_errors;
            total.output_errors+=all[i].output_errors;
        }
        printf("kind=%u seen=%llu emitted=%llu bytes=%llu invalid=%llu read_errors=%llu output_errors=%llu\n",
            key,(unsigned long long)total.seen,(unsigned long long)total.emitted,(unsigned long long)total.payload_bytes,
            (unsigned long long)total.invalid,(unsigned long long)total.read_errors,(unsigned long long)total.output_errors);
        if (total.invalid || total.read_errors || total.output_errors || total.seen!=total.emitted) rc=1;
    }
    free(all); ring_buffer__free(buffer); if (fclose(file)) rc=1; bpf_object__close(obj);
    return rc;
}
