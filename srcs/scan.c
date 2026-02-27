#include "ft_nmap.h"

void execute_scan(int read_index, t_nmap * nmap) {
    char * buff;
    struct ip * ip_hdr;
    struct tcphdr * tcp_hdr;
    struct udphdr * udp_hdr;
    struct icmphdr * icmp_hdr;
    int ip_header_len;
    int tcp_flags;
    int src_port;
    int dest_port;
    unsigned int ip_addr;
    enum e_scan scan;
    enum e_scan_result result;

    buff = nmap->rcv_buf[read_index];
    // Unpack the IP frame
    ip_hdr = (struct ip*)(buff + SLL_HEADER_LEN);
    ip_header_len = ip_hdr->ip_hl * 4;
    ip_addr = ip_hdr->ip_src.s_addr;
    // Unpack the contents of the IP frame
    switch(ip_hdr->ip_p) {
        case IPPROTO_TCP:
            tcp_hdr = (struct tcphdr*)((char*)ip_hdr + ip_header_len);
            tcp_flags = tcp_hdr->th_flags;
            src_port = ntohs(tcp_hdr->th_sport);
            dest_port = ntohs(tcp_hdr->th_dport);
            scan = get_scan_from_port(dest_port, nmap);
            // Case where we have syn scan, and syn/ack response
            if ((tcp_flags ^ (TH_SYN | TH_ACK)) == 0)
                set_task_status(src_port, ip_addr, SCAN_SYN, OPEN, nmap);
            // Case where we have a ack scan, and RST response
            else if (scan == SCAN_ACK)
                set_task_status(src_port, ip_addr, SCAN_ACK, UNFILTERED, nmap);
            // Case where we have a syn/fin/null/xmas scan, and RST response
            else
                set_task_status(src_port, ip_addr, scan, CLOSED, nmap);
            break;
        case IPPROTO_ICMP:
            icmp_hdr = (struct icmphdr*)((char*)ip_hdr + ip_header_len);
            // Extract message that caused the icmp packet to be sent
            ip_hdr = (struct ip*)((char*)icmp_hdr + 8);
            ip_header_len = ip_hdr->ip_hl * 4;
            ip_addr = ip_hdr->ip_dst.s_addr;
            if (ip_hdr->ip_p == IPPROTO_TCP) {
                // Extract port from the TCP packet that caused the ICMP packet to be sent
                tcp_hdr = (struct tcphdr*)((char*)ip_hdr + ip_header_len);
                dest_port = ntohs(tcp_hdr->th_dport);
                set_task_status(dest_port, ip_addr, get_scan_from_flags(tcp_hdr), FILTERED, nmap);
            }
            else if (ip_hdr->ip_p == IPPROTO_UDP) {
                // Extract port from the UDP packet that caused the ICMP packet to be sent
                udp_hdr = (struct udphdr*)((char*)ip_hdr + ip_header_len);
                dest_port = ntohs(udp_hdr->uh_dport);
                // See documentation https://nmap.org/book/scan-methods-udp-scan.html
                if (icmp_hdr->code == 3)
                    result = CLOSED;
                else
                    result = FILTERED;
                set_task_status(dest_port, ip_addr, SCAN_UDP, result, nmap);
            }
            break;
        case IPPROTO_UDP:
            udp_hdr = (struct udphdr*)((char*)ip_hdr + ip_header_len);
            src_port = ntohs(udp_hdr->uh_sport);
            set_task_status(src_port, ip_addr, SCAN_UDP, OPEN, nmap);
            break;
    }
}

enum e_scan get_scan_from_port(int port, t_nmap * nmap) {
    for (int i = SCAN_SYN ; i < SCAN_COUNT ; i++)
        if (nmap->ports[i] == port)
            return i;
    return SCAN_COUNT;
}

enum e_scan get_scan_from_flags(struct tcphdr * hdr) {
    switch(hdr->th_flags) {
        case 0:
            return SCAN_NULL;
        case TH_FIN:
            return SCAN_FIN;
        case TH_FIN | TH_PUSH | TH_URG:
            return SCAN_XMAS;
        case TH_ACK:
            return SCAN_ACK;
        default:
        case TH_SYN:
            return SCAN_SYN;
    }
}

void set_task_status(int port, unsigned int ip, enum e_scan scan, enum e_scan_result result, t_nmap * nmap) {
    t_task * task;
    pthread_mutex_lock(&nmap->lock_task_list);
    for (int i = 0 ; i < nmap->nb_tasks ; i++) {
        task = &nmap->task_list[i];
        if (task->ip == ip && task->port == port && task->scan == scan) {
            if (task->status == DONE) {
                pthread_mutex_unlock(&nmap->lock_task_list);
                break;
            }
            task->status = DONE;
            task->result = result;
            pthread_mutex_unlock(&nmap->lock_task_list);
            pthread_mutex_lock(&nmap->lock_nb_tasks_done);
            nmap->nb_tasks_done++;
            pthread_mutex_unlock(&nmap->lock_nb_tasks_done);
            break;
        }
    }
}

void resolve_no_response(t_nmap * nmap) {
    for (int i = 0 ; i < nmap->nb_tasks ; i++) {
        t_task * task = &nmap->task_list[i];
        if (task->result != NO_RESPONSE)
            continue ;
        switch (task->scan) {
            case SCAN_NULL:
            case SCAN_FIN:
            case SCAN_XMAS:
            case SCAN_UDP:
                task->result = OPEN_FILTERED;
                break;
            default:
            case SCAN_ACK:
            case SCAN_SYN:
                task->result = FILTERED;
        }
        task->status = DONE;
    }
}