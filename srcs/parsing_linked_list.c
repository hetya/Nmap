# include "parsing.h"

int add_ip(t_parsing *parsing, in_addr_t ip)
{
	t_ip_linked_list	*list;
	t_ip_linked_list	*new_ip;

	list = parsing->ip_list;
	while (list && list->next)
	{
		if (list->ip == ip)
			return (0);
		list = list->next;
	}
	if (list && list->ip == ip)
		return (0);
	new_ip = malloc(sizeof(t_ip_linked_list));
	if (!new_ip)
	{
		perror("malloc");
		clean_parsing(parsing);
		exit(1);
	}
	new_ip->ip = ip;
	new_ip->next = NULL;
	if (!parsing->ip_list)
		parsing->ip_list = new_ip;
	else
		list->next = new_ip;
	return (0);
}

void	clean_ip_list(t_ip_linked_list *list)
{
	t_ip_linked_list	*next;

	while (list)
	{
		next = list->next;
		free(list);
		list = next;
	}
	list = NULL;
}