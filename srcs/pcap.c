#include "ft_nmap.h"

void start_pcap(t_nmap * nmap) {
    // Send the first packet immediately, to start the loop
    send_packet(0, nmap);
    pcap_loop(nmap->pcap_handle, 0, packet_handler, (u_char*)nmap);
}

void packet_handler(u_char * args, const struct pcap_pkthdr * packet_header, const u_char *packet_body) {
    int local_rcv_buf_r;
    int local_rcv_buf_w;
    int local_nb_tasks_done;
    static int task_index = 1;
    t_nmap * nmap = (t_nmap*)args;
    (void)packet_header;

    // Check if packets should be sent based on sending window
    get_local_variables(&local_rcv_buf_r, &local_rcv_buf_w, &local_nb_tasks_done, nmap);
    if (local_rcv_buf_r + SEND_WINDOW >= local_rcv_buf_w)
        // Send packets
        for (int i = 0 ; i < PACKET_WAVE_SIZE && task_index < nmap->nb_tasks ; i++, task_index++)
            send_packet(task_index, nmap);
    // Manage packet resend
    check_resend(nmap);
    // Filter packets
    if (filter(packet_body, task_index, nmap)) {
    // Put packet in buffer
        pthread_mutex_lock(&nmap->lock_rcv_buf_w);
        nmap->rcv_buf[nmap->rcv_buf_w] = (char*)packet_body;
        nmap->rcv_buf_w++;
        pthread_mutex_unlock(&nmap->lock_rcv_buf_w);
    }
    // Stop condition
    get_local_variables(&local_rcv_buf_r, &local_rcv_buf_w, &local_nb_tasks_done, nmap);
    if (local_nb_tasks_done >= nmap->nb_tasks) {
        // Deal with tasks where no response was received in time
        resolve_no_response(nmap);
        // Print results on screen
        print_result(nmap);
        cleanup(nmap);
        // Program end
        exit(0);
    }
}

void check_resend(t_nmap * nmap) {
    struct timeval current_time;
    double timediff;

    if (gettimeofday(&current_time, NULL)) {
        cleanup(nmap);
        fprintf(TIME_ERR);
        exit(1);
    }
    pthread_mutex_lock(&nmap->lock_task_list);
    // Iterate over the list of tasks until the first pending task is found
    for (int i = 0 ; i < nmap->nb_tasks && nmap->task_list[i].status != PENDING ; i++) {
        if (nmap->task_list[i].status == DONE)
            continue ;
        // Compute time since packet was sent in ms
        timediff = (current_time.tv_sec - nmap->task_list[i].send_time.tv_sec) * 1000
                    + ((double)(current_time.tv_usec - nmap->task_list[i].send_time.tv_usec)) / 1000;
        // Go to next task if timeout has not expired
        if (timediff <= PACKET_TIMEOUT)
            continue;
        // If packet was sent once, and timeout has expired, then resend
        if (nmap->task_list[i].status == SENT) {
            pthread_mutex_unlock(&nmap->lock_task_list);
            send_packet(i, nmap);
            pthread_mutex_lock(&nmap->lock_task_list);
            continue;
        }
        // If packet was already resent and timeout expired again, treat as no response
        nmap->task_list[i].status = DONE;
        nmap->task_list[i].result = NO_RESPONSE;
        pthread_mutex_unlock(&nmap->lock_task_list);
        pthread_mutex_lock(&nmap->lock_nb_tasks_done);
        nmap->nb_tasks_done++;
        pthread_mutex_unlock(&nmap->lock_nb_tasks_done);
        pthread_mutex_lock(&nmap->lock_task_list);
    }
    pthread_mutex_unlock(&nmap->lock_task_list);
}

void send_tcp_packet(int flag, enum e_scan scan, struct sockaddr_in * addr, t_nmap * nmap) {
    char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)];
    struct pseudoTcpHeader pseudoHeader;
    struct iphdr * iph;
    struct tcphdr * tcph;

    memset(packet, 0, sizeof(struct iphdr) + sizeof(struct tcphdr));
    iph = (struct iphdr *)packet;
    tcph = (struct tcphdr *)(packet + sizeof(struct iphdr));
    iph->version = 4;
    iph->ihl = 5;
    iph->tos = 0;
    iph->tot_len = sizeof(struct iphdr) + sizeof(struct tcphdr);
    iph->id = htons(54321);
    iph->frag_off = 0;
    iph->ttl = 255;
    iph->protocol = IPPROTO_TCP;
    iph->check = 0;
    iph->saddr = nmap->localAddress;
    iph->daddr = addr->sin_addr.s_addr;
    iph->check = checksum(packet, iph->tot_len);

    tcph->source = htons(nmap->ports[scan]);
    tcph->dest = addr->sin_port;
    tcph->seq = 1;
    tcph->ack_seq = 0;
    tcph->doff = sizeof(struct tcphdr) / 4;
    tcph->th_flags = flag;
    tcph->window = htons(5840);
    tcph->urg_ptr = 0;
    tcph->check = 0;

    memset(&pseudoHeader, 0, sizeof(pseudoHeader));
    pseudoHeader.ip_src = nmap->localAddress;
    pseudoHeader.ip_dst = addr->sin_addr.s_addr;
    pseudoHeader.zero = 0;
    pseudoHeader.protocol = IPPROTO_TCP;
    pseudoHeader.tcp_len = htons(sizeof(struct tcphdr));
    memcpy(&pseudoHeader.tcph, tcph, sizeof(struct tcphdr));

    tcph->check = checksum(&pseudoHeader, sizeof(struct pseudoTcpHeader));
    if (sendto(nmap->sock_raw, packet, iph->tot_len, 0, (struct sockaddr *)addr, sizeof(struct sockaddr_in)) < 0) {
        cleanup(nmap);
        fprintf(SEND_ERR);
        exit(1);
    }
}

void send_udp_packet(struct sockaddr_in * addr, t_nmap * nmap) {
    char * data = "pouet";
    char packet[sizeof(struct iphdr) + sizeof(struct udphdr) + strlen(data)];
    struct iphdr *iph;
    struct udphdr *udph;

    memset(packet, 0, sizeof(struct iphdr) + sizeof(struct udphdr) + strlen(data));
    iph = (struct iphdr *)packet;
    udph = (struct udphdr *)(packet + sizeof(struct iphdr));
    iph->version = 4;
    iph->ihl = 5;
    iph->tos = 0;
    iph->tot_len = sizeof(struct iphdr) + sizeof(struct udphdr) + strlen(data);
    iph->id = htons(54321);
    iph->frag_off = 0;
    iph->ttl = 255;
    iph->protocol = IPPROTO_UDP;
    iph->check = 0;
    iph->saddr = nmap->localAddress;
    iph->daddr = addr->sin_addr.s_addr;
    iph->check = checksum(packet, iph->tot_len);

    udph->source = htons(nmap->ports[SCAN_UDP]);
    udph->dest = addr->sin_port;
    udph->len = htons(sizeof(struct udphdr) + strlen(data));
    udph->check = 0;
    memcpy(packet + sizeof(struct iphdr) + sizeof(struct udphdr), data, strlen(data));

    if (sendto(nmap->sock_raw, packet, iph->tot_len, 0, (struct sockaddr *)addr, sizeof(struct sockaddr_in)) < 0) {
        cleanup(nmap);
        fprintf(SEND_ERR);
        exit(1);
    }
}

void set_host_address(in_addr_t dest_ip, t_nmap * nmap) {
	struct sockaddr_in dummy;
	int temp_sock;

    // Get adress of host
	temp_sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (temp_sock == -1) {
		free(nmap->task_list);
		fprintf(SOCK_ERR);
		exit(1);
	}
	memset(&dummy, 0, sizeof(dummy));
	dummy.sin_family = AF_INET;
	dummy.sin_port = htons(80);
    dummy.sin_addr.s_addr = dest_ip;
	if (connect(temp_sock, (struct sockaddr*)&dummy, sizeof(dummy)) == -1)	{
		cleanup(nmap);
		fprintf(CONNECT_ERR);
		exit(1);
	}
	struct sockaddr_in local_addr;
	socklen_t addr_len = sizeof(local_addr);
	if (getsockname(temp_sock, (struct sockaddr*)&local_addr, &addr_len) == -1)	{
        cleanup(nmap);
		fprintf(SOCK_NAME_ERR);
		exit(1);
	}
	close(temp_sock);
	nmap->localAddress = local_addr.sin_addr.s_addr;
}

void send_packet(int task_index, t_nmap * nmap) {
    struct sockaddr_in addr;
    t_task * task;
    
    task = &nmap->task_list[task_index];
    // Setup socket for sending
    bzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(task->port);
    addr.sin_addr.s_addr = task->ip;
    // Update the status of the task
    pthread_mutex_lock(&nmap->lock_task_list);
    if (task->status == PENDING)
        task->status = SENT;
    else
        task->status = RESENT;
    if (gettimeofday(&task->send_time, NULL)) {
        cleanup(nmap);
        fprintf(TIME_ERR);
        exit(1);
    }
    pthread_mutex_unlock(&nmap->lock_task_list);
    set_host_address(task->ip, nmap);
    // Actually send the data
    switch(task->scan) {
        case SCAN_UDP:
            send_udp_packet(&addr, nmap);
            break;
        case SCAN_SYN:
            send_tcp_packet(TH_SYN, SCAN_SYN, &addr, nmap);
            break;
        case SCAN_FIN:
            send_tcp_packet(TH_FIN, SCAN_FIN, &addr, nmap);
            break;
        case SCAN_XMAS:
            send_tcp_packet(TH_PUSH | TH_FIN | TH_URG, SCAN_XMAS, &addr, nmap);
            break;
        case SCAN_ACK:
            send_tcp_packet(TH_ACK, SCAN_ACK, &addr, nmap);
            break;
        default:
        case SCAN_NULL:
            send_tcp_packet(0, SCAN_NULL, &addr, nmap);
            break;
    }
}

bool filter(const u_char *packet_body, int task_index, t_nmap * nmap) {
    struct ip *ip_hdr;
    int ip_header_len;
    int src_addr;
    uint16_t port;
    struct icmphdr * icmp_hdr;
    struct tcphdr * tcp_hdr;
    struct udphdr * udp_hdr;

    // Get IP header
    packet_body += SLL_HEADER_LEN;
    ip_hdr = (struct ip*)packet_body;
    src_addr = ip_hdr->ip_src.s_addr;
    ip_header_len = ip_hdr->ip_hl * 4;
    // Verify TCP packet is wanted
    if (ip_hdr->ip_p == IPPROTO_TCP) {
        // Get TCP header
        packet_body += ip_header_len;
        tcp_hdr = (struct tcphdr*)packet_body;
        int port = ntohs(tcp_hdr->th_sport);
        // Check if the dest port is in ports list
        if (!is_pkt_port_in_ports(ntohs(tcp_hdr->th_dport), nmap))
            return false;
        // Check if the flags of the TCP header have SYN/ACK or RST
        if (!((tcp_hdr->th_flags ^ (TH_SYN | TH_ACK)) == 0 || (tcp_hdr->th_flags ^ TH_RST) == 0 || (tcp_hdr->th_flags ^ (TH_RST | TH_ACK)) == 0))
            return false;
        // Check the source address and port correspond to something in the task list
        return is_pkt_sent(src_addr, port, task_index, nmap);
    }
    else if (ip_hdr->ip_p == IPPROTO_UDP) {
        // Get UDP header
        packet_body += ip_header_len;
        udp_hdr = (struct udphdr*)packet_body;
        port = ntohs(udp_hdr->uh_sport);
        // Check if the dest port is in ports list
        if (!is_pkt_port_in_ports(ntohs(udp_hdr->uh_dport), nmap))
            return false;
        // Check the source address and port correspond to something in the task list
        return is_pkt_sent(src_addr, port, task_index, nmap);
    }
    else if (ip_hdr->ip_p == IPPROTO_ICMP) {
        // Get ICMP header
        icmp_hdr = (struct icmphdr*)(packet_body + ip_header_len);
        if (!(icmp_hdr->type == 3 && (icmp_hdr->code == 1 ||
                                      icmp_hdr->code == 2 ||
                                      icmp_hdr->code == 3 ||
                                      icmp_hdr->code == 9 ||
                                      icmp_hdr->code == 10 ||
                                      icmp_hdr->code == 13)))
            return false;
        // Extract message that caused error
        ip_hdr = (struct ip*)((char*)icmp_hdr + 8);
        ip_header_len = ip_hdr->ip_hl * 4;
        src_addr = ip_hdr->ip_dst.s_addr;
        if (ip_hdr->ip_p == IPPROTO_TCP) {
            // Check the TCP packet is a SYN/NULL/FIN/XMAS/ACK request
            tcp_hdr = (struct tcphdr*)((char*)ip_hdr + ip_header_len);
            if (!((tcp_hdr->th_flags ^ TH_SYN) == 0 ||
                  (tcp_hdr->th_flags == 0) ||
                  (tcp_hdr->th_flags ^ TH_FIN) == 0 ||
                  (tcp_hdr->th_flags ^ (TH_PUSH | TH_FIN | TH_URG)) == 0 ||
                  (tcp_hdr->th_flags ^ TH_ACK) == 0))
                return false;
            // Get the destination port from the TCP packet that caused the ICMP message to be sent
            port = ntohs(tcp_hdr->th_dport);
        }
        else if (ip_hdr->ip_p == IPPROTO_UDP) {
            // Get the destination port from the UDP packet that caused the ICMP message to be sent
            udp_hdr = (struct udphdr*)((char*)ip_hdr + ip_header_len);
            port = ntohs(udp_hdr->uh_dport);
        }
        else
            // Case where the packet that caused the ICMP message to be sent is not TCP or UDP
            return false;
        // Check the source address and port correspond to something in the task list
        return is_pkt_sent(src_addr, port, task_index, nmap);
    }
    else
        return false;

}

bool is_pkt_port_in_ports(int port, t_nmap * nmap) {
    for (int i = SCAN_SYN ; i < SCAN_COUNT ; i++)
        if (nmap->ports[i] == port)
            return true;
    return false;
}

bool is_pkt_sent(unsigned int ip, uint16_t port, int task_index, t_nmap * nmap) {
    if (task_index <= 0)
        return false;
    pthread_mutex_lock(&nmap->lock_task_list);
    for (int i = 0 ; i < task_index ; i++)
        if (nmap->task_list[i].ip == ip && nmap->task_list[i].port == port && (nmap->task_list[i].status == SENT || nmap->task_list[i].status == RESENT)) {
            pthread_mutex_unlock(&nmap->lock_task_list);
            return true;
        }
    pthread_mutex_unlock(&nmap->lock_task_list);
    return false;
}