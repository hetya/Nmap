#include "ft_nmap.h"

static void	swap(int *arr, int i, int j)
{
	int	tmp;

	tmp = arr[i];
	arr[i] = arr[j];
	arr[j] = tmp;
}

static int	partition(int *arr, int left, int right)
{
	int	pivot;
	int	i;
	int	j;

	i = left;
	j = left - 1;
	pivot = arr[right];
	while (i < right)
	{
		if (arr[i] < pivot)
		{
			j++;
			swap(arr, j, i);
		}
		i++;
	}
	swap(arr, j + 1, right);
	return (j + 1);
}

static void	quick_sort(int *arr, int left, int right)
{
	int	pi;

	if (left < right)
	{
		pi = partition(arr, left, right);
		quick_sort(arr, pi + 1, right);
		quick_sort(arr, left, pi - 1);
	}
}

int	*sort_ports(int *tab, size_t len)
{
    if (!tab || len < 2)
        return (tab);
    quick_sort(tab, 0, len - 1);
	return (tab);
}