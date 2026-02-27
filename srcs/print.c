# include "ft_nmap.h"
# include "parsing.h"

void print_summary(t_nmap *nmap, t_parsing *parsing)
{
	char *scan_type[] = {"SYN", "NULL", "FIN", "XMAS", "ACK", "UDP"};
	printf("Scan Configurations\n");
	printf("Target Ip-Address : ");
	for(t_ip_linked_list *tmp = parsing->ip_list; tmp; tmp = tmp->next)
	{
		struct in_addr ip_addr;
		ip_addr.s_addr = tmp->ip;
		printf("%s ", inet_ntoa(ip_addr));
	}
	printf("\nNo of Ports to scan : %ld\n", parsing->nb_ports);
	printf("Scans to be performed : ");
	for (int i = 0; i < 6; i++)
		if (parsing->scans & (1 << i))
			printf("%s ", scan_type[i]);
	printf("\nNo of threads : %d\n", nmap->nb_threads);
}

void print_port_line(const unsigned int port, int8_t *scans_result, bool is_display_open)
{
	int			i;
	bool		conclusion_status;
	int			written_char;
	const char *scan_type[] = {"SYN", "NULL", "FIN", "XMAS", "ACK", "UDP"};
	const char *scan_result[] = {"Open", "Closed", "Filtered", "Open|Filtered", "Unfiltered"};

	conclusion_status = 0;
	for (i = 0; i < 6 && !conclusion_status; i++)
		if (scans_result[i] == 0)
			conclusion_status = 1;
	if (is_display_open != conclusion_status)
		return ;
	printf("%-5d\t%-20s\t", port, get_service_name(port) ? get_service_name(port) : "Unassigned");
	written_char = 0;
	for (i = 0; i < 6; i++)
	{
		if (scans_result[i] == -1)
			continue ;
		written_char += printf("%s(%s)", scan_type[i], scan_result[scans_result[i]]);
	}
	printf("%*s", 100 - written_char, " ");
	printf("\t%s\n", conclusion_status ? "Open" : "Closed");
	printf("\n");
}

void print_result(t_nmap *nmap)
{
	int				first_ip_index;
	int				current_port;
	struct timeval	end_time;
	int8_t			scans_result[6];
	bool			display_open;

	display_open = 1;
	gettimeofday(&end_time, NULL);
	memset(scans_result, -1, sizeof(scans_result));
	printf("Scan took %.5f secs\n", (double)(end_time.tv_sec - nmap->start_time.tv_sec) + (double)(end_time.tv_usec - nmap->start_time.tv_usec) / 1000000);
	first_ip_index = 0;
	current_port = nmap->task_list[0].port;
	for (int i = 0; i < nmap->nb_tasks; i++)
	{
		if ((display_open && i == 0) || nmap->task_list[first_ip_index].ip != nmap->task_list[i].ip)
		{
			first_ip_index = i;
			printf("\n\n........\n");
			printf("IP address: %s\n", inet_ntoa((struct in_addr){nmap->task_list[i].ip}));
			printf("Open ports:\n");
			printf("Port\tService Name\t\tScan Results\t\t\t\t\t\t\t\t\t\t\t\tConclusion\n");
			printf("--------------------------------------------------------------------------------------------------------------------------------------------------\n");

		}
		if (nmap->task_list[first_ip_index].ip == nmap->task_list[i].ip && nmap->task_list[i].port == current_port)
			scans_result[nmap->task_list[i].scan] = nmap->task_list[i].result;
		if (i + 1 >= nmap->nb_tasks || (nmap->task_list[i].ip != nmap->task_list[i + 1].ip || nmap->task_list[i].port != nmap->task_list[i + 1].port))
		{
			print_port_line(current_port, scans_result, display_open);
			if (i + 1 < nmap->nb_tasks)
				current_port = nmap->task_list[i + 1].port;
			memset(scans_result, -1, sizeof(scans_result));
		}
		if (i + 1 >= nmap->nb_tasks || nmap->task_list[i].ip != nmap->task_list[i + 1].ip)
		{
			if (display_open)
			{
				i = first_ip_index - 1; // -1 to counter the increment in the for loop
				printf("\nClosed/Filtered/Unfiltered ports:\n");
				printf("Port\tService Name\t\tScan Results\t\t\t\t\t\t\t\t\t\t\t\tConclusion\n");
				printf("--------------------------------------------------------------------------------------------------------------------------------------------------\n");
				current_port = nmap->task_list[i + 1].port;
			}
			display_open = !display_open;
		}
	}

}