/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2013-2018 Linaro Limited
 */

#include <odp_posix_extensions.h>

#include <sched.h>

#include <odp/api/cpumask.h>
#include <odp/api/init.h>
#include <odp_config_internal.h>
#include <odp_debug_internal.h>
#include <odp_global_data.h>
#include <odp_init_internal.h>

#include <stdlib.h>
#include <string.h>

#include <dirent.h>
#include <errno.h>
#include <sys/types.h>

/* Check that mask can hold all system CPUs*/
ODP_STATIC_ASSERT(ODP_CPUMASK_SIZE >= CPU_SETSIZE,
		  "ODP_CPUMASK_SIZE_TOO_SMALL");

/* Check that mask type is large enough */
ODP_STATIC_ASSERT(sizeof(odp_cpumask_t) >= sizeof(cpu_set_t),
		  "ODP_CPUMASK_T_TOO_SMALL");

void odp_cpumask_from_str(odp_cpumask_t *mask, const char *str_in)
{
	cpu_set_t cpuset;
	const char *str = str_in;
	const char *p;
	int cpu = 0;
	int len = strlen(str);

	CPU_ZERO(&cpuset);
	odp_cpumask_zero(mask);

	/* Strip leading "0x"/"0X" if present and verify length */
	if ((len >= 2) && ((str[1] == 'x') || (str[1] == 'X'))) {
		str += 2;
		len -= 2;
	}
	if (!len)
		return;

	/* Walk string from LSB setting cpu bits */
	for (p = str + len - 1; (len > 0) && (cpu < CPU_SETSIZE); p--, len--) {
		char c = *p;
		int value;
		int idx;

		/* Convert hex nibble, abort when invalid value found */
		if ((c >= '0') && (c <= '9'))
			value = c - '0';
		else if ((c >= 'A') && (c <= 'F'))
			value = c - 'A' + 10;
		else if ((c >= 'a') && (c <= 'f'))
			value = c - 'a' + 10;
		else
			return;

		/* Walk converted nibble and set bits in mask */
		for (idx = 0; idx < 4; idx++, cpu++)
			if (value & (1 << idx))
				CPU_SET(cpu, &cpuset);
	}

	/* Copy the computed mask */
	memcpy(mask, &cpuset, sizeof(cpuset));
}

int32_t odp_cpumask_to_str(const odp_cpumask_t *mask, char *str, int32_t len)
{
	char *p = str;
	int cpu = odp_cpumask_last(mask);
	int nibbles;
	int value;

	/* Handle bad string length, need at least 4 chars for "0x0" and
	 * terminating null char */
	if (len < 4)
		return -1; /* Failure */

	/* Handle no CPU found */
	if (cpu < 0) {
		strcpy(str, "0x0");
		return strlen(str) + 1; /* Success */
	}
	/* CPU was found and cpu >= 0 */

	/* Compute number of nibbles in cpumask that have bits set */
	nibbles = (cpu / 4) + 1;

	/* Verify minimum space (account for "0x" and termination) */
	if (len < (3 + nibbles))
		return -1; /* Failure */

	/* Prefix */
	*p++ = '0';
	*p++ = 'x';

	/*
	 * Now we can scan the cpus down to zero and
	 * build the string one nibble at a time
	 */
	value = 0;
	do {
		/* Set bit to go into the current nibble */
		if (CPU_ISSET(cpu, (const cpu_set_t *)mask))
			value |= 1 << (cpu % 4);

		/* If we are on a nibble boundary flush value to string */
		if (0 == (cpu % 4)) {
			if (value < 0xA)
				*p++ = '0' + value;
			else
				*p++ = 'A' + value - 0xA;
			value = 0;
		}
	} while (cpu--);

	/* Terminate the string */
	*p++ = 0;
	return p - str; /* Success */
}

void odp_cpumask_zero(odp_cpumask_t *mask)
{
	CPU_ZERO((cpu_set_t *)mask);
}

void odp_cpumask_set(odp_cpumask_t *mask, int cpu)
{
	CPU_SET(cpu, (cpu_set_t *)mask);
}

void odp_cpumask_setall(odp_cpumask_t *mask)
{
	int cpu;

	for (cpu = 0; cpu < CPU_SETSIZE; cpu++)
		CPU_SET(cpu, (cpu_set_t *)mask);
}

void odp_cpumask_clr(odp_cpumask_t *mask, int cpu)
{
	CPU_CLR(cpu, (cpu_set_t *)mask);
}

int odp_cpumask_isset(const odp_cpumask_t *mask, int cpu)
{
	return CPU_ISSET(cpu, (const cpu_set_t *)mask);
}

int odp_cpumask_count(const odp_cpumask_t *mask)
{
	return CPU_COUNT((const cpu_set_t *)mask);
}

void odp_cpumask_and(odp_cpumask_t *dest, const odp_cpumask_t *src1,
		     const odp_cpumask_t *src2)
{
	CPU_AND((cpu_set_t *)dest, (const cpu_set_t *)src1,
		(const cpu_set_t *)src2);
}

void odp_cpumask_or(odp_cpumask_t *dest, const odp_cpumask_t *src1,
		    const odp_cpumask_t *src2)
{
	CPU_OR((cpu_set_t *)dest, (const cpu_set_t *)src1,
	       (const cpu_set_t *)src2);
}

void odp_cpumask_xor(odp_cpumask_t *dest, const odp_cpumask_t *src1,
		     const odp_cpumask_t *src2)
{
	CPU_XOR((cpu_set_t *)dest, (const cpu_set_t *)src1,
		(const cpu_set_t *)src2);
}

int odp_cpumask_equal(const odp_cpumask_t *mask1,
		      const odp_cpumask_t *mask2)
{
	return CPU_EQUAL((const cpu_set_t *)mask1, (const cpu_set_t *)mask2);
}

void odp_cpumask_copy(odp_cpumask_t *dest, const odp_cpumask_t *src)
{
	memcpy(dest, src, sizeof(odp_cpumask_t));
}

int odp_cpumask_first(const odp_cpumask_t *mask)
{
	int cpu;

	for (cpu = 0; cpu < CPU_SETSIZE; cpu++)
		if (odp_cpumask_isset(mask, cpu))
			return cpu;
	return -1;
}

int odp_cpumask_last(const odp_cpumask_t *mask)
{
	int cpu;

	for (cpu = CPU_SETSIZE - 1; cpu >= 0; cpu--)
		if (odp_cpumask_isset(mask, cpu))
			return cpu;
	return -1;
}

int odp_cpumask_next(const odp_cpumask_t *mask, int cpu)
{
	for (cpu += 1; cpu < CPU_SETSIZE; cpu++)
		if (odp_cpumask_isset(mask, cpu))
			return cpu;
	return -1;
}

/*
 * This function obtains system information specifying which cpus are
 * available at boot time.
 */
static int get_available_cpus(void)
{
	cpu_set_t cpuset;
	int cpu, ret;

	odp_cpumask_zero(&odp_global_ro.all_cpus);

	CPU_ZERO(&cpuset);
	ret = sched_getaffinity(0, sizeof(cpuset), &cpuset);

	if (ret < 0) {
		_ODP_ERR("Failed to get cpu affinity");
			return -1;
	}

	for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (CPU_ISSET(cpu, &cpuset)) {
			if (odp_global_ro.num_cpus_installed >= CONFIG_NUM_CPU_IDS) {
				_ODP_WARN("Limiting available CPUs to CONFIG_NUM_CPU_IDS (%d)\n",
					  CONFIG_NUM_CPU_IDS);
				break;
			}

			odp_global_ro.num_cpus_installed++;
			odp_cpumask_set(&odp_global_ro.all_cpus, cpu);
		}
	}

	/* Initialize control and worker masks with all CPUs */
	odp_cpumask_copy(&odp_global_ro.control_cpus, &odp_global_ro.all_cpus);
	odp_cpumask_copy(&odp_global_ro.worker_cpus, &odp_global_ro.all_cpus);

	return 0;
}

/*
 * This function creates reasonable default cpumasks for control tasks
 * from the set of CPUs available at boot time.
 * This function assumes that the global control cpumask contains
 * a list of all installed CPUs, and that no control cpumask was specified.
 */
static void init_default_control_cpumask(int worker_cpus_default)
{
	odp_cpumask_t *control_mask = &odp_global_ro.control_cpus;
	odp_cpumask_t *worker_mask = &odp_global_ro.worker_cpus;
	const odp_cpumask_t *all_cpus = &odp_global_ro.all_cpus;
	int first = odp_cpumask_first(all_cpus);
	int second = first >= 0 ? odp_cpumask_next(all_cpus, first) : -1;
	int cpu;

	/* (Bits for all available CPUs are SET in control cpumask) */

	if (worker_cpus_default) {
		/*
		 * With one or two CPUs, use the first CPU for control. With three or more, leave
		 * the first CPU for the kernel, use the second for control and the rest for
		 * workers.
		 */
		if (odp_global_ro.num_cpus_installed < 3) {
			if (second >= 0)
				odp_cpumask_clr(control_mask, second);
		} else {
			odp_cpumask_clr(control_mask, first);

			cpu = odp_cpumask_first(worker_mask);
			while (cpu >= 0) {
				odp_cpumask_clr(control_mask, cpu);
				cpu = odp_cpumask_next(worker_mask, cpu);
			}
		}
	} else {
		/* Control CPUs must not overlap the specified worker CPUs */
		cpu = odp_cpumask_first(worker_mask);
		while (cpu >= 0) {
			odp_cpumask_clr(control_mask, cpu);
			cpu = odp_cpumask_next(worker_mask, cpu);
		}

		/*
		 * With one or two CPUs, ensure the first CPU is available for control. With three
		 * or more, use the first CPU for control only if workers took the second one.
		 */
		if (odp_global_ro.num_cpus_installed < 3) {
			if (first >= 0)
				odp_cpumask_set(control_mask, first);

			if (second >= 0)
				odp_cpumask_clr(control_mask, second);
		} else {
			if (odp_cpumask_isset(worker_mask, second))
				odp_cpumask_set(control_mask, first);
			else
				odp_cpumask_clr(control_mask, first);
		}
	}
}

/*
 * This function creates reasonable default cpumasks for worker tasks
 * from the set of CPUs available at boot time.
 * This function assumes that the global worker cpumask contains
 * a list of all installed CPUs, and that no worker cpumask was specified.
 */
static void init_default_worker_cpumask(int control_cpus_default)
{
	odp_cpumask_t *control_mask = &odp_global_ro.control_cpus;
	odp_cpumask_t *worker_mask = &odp_global_ro.worker_cpus;
	const odp_cpumask_t *all_cpus = &odp_global_ro.all_cpus;
	int first = odp_cpumask_first(all_cpus);
	int second = first >= 0 ? odp_cpumask_next(all_cpus, first) : -1;
	int cpu;

	/* (Bits for all available CPUs are SET in worker cpumask) */

	if (control_cpus_default) {
		/*
		 * The first CPU is used for workers only on uniprocessor systems. With three or
		 * more CPUs, the second CPU is reserved for control.
		 */
		if (odp_global_ro.num_cpus_installed > 1)
			odp_cpumask_clr(worker_mask, first);

		if (odp_global_ro.num_cpus_installed > 2)
			odp_cpumask_clr(worker_mask, second);
	} else {
		/* Worker CPUs must not overlap the specified control CPUs */
		cpu = odp_cpumask_first(control_mask);
		while (cpu >= 0) {
			odp_cpumask_clr(worker_mask, cpu);
			cpu = odp_cpumask_next(control_mask, cpu);
		}

		/* On uniprocessor systems, share the first CPU between control and workers */
		if (odp_global_ro.num_cpus_installed < 2) {
			if (first >= 0)
				odp_cpumask_set(worker_mask, first);
		} else {
			odp_cpumask_clr(worker_mask, first);
		}
	}
}

/*
 * This function creates reasonable default cpumasks for control and worker
 * tasks from the set of CPUs available at boot time.
 * It also allows the default cpumasks to be overridden by
 * externally specified cpumasks passed in as initialization parameters.
 */
int _odp_cpumask_init_global(const odp_init_t *params)
{
	odp_cpumask_t *control_mask = &odp_global_ro.control_cpus;
	odp_cpumask_t *worker_mask = &odp_global_ro.worker_cpus;
	odp_cpumask_t check_mask;
	int control_cpus_default = 1;
	int worker_cpus_default = 1;

	/*
	 * Initialize the global control and worker cpumasks with lists of
	 * all installed CPUs.  Return an error if this procedure fails.
	 */
	if (!get_available_cpus()) {
		if (params) {
			if (params->control_cpus) {
				/*
				 * If uninstalled control CPUs were specified,
				 * then return an error.  Otherwise copy the
				 * specified control cpumask into the global
				 * control cpumask for later reference.
				 */
				odp_cpumask_and(&check_mask, control_mask,
						params->control_cpus);
				if (odp_cpumask_equal(params->control_cpus,
						      &check_mask)) {
					odp_cpumask_copy(control_mask,
							 params->control_cpus);
					control_cpus_default = 0;
				} else {
					return -1;
				}
			}
			if (params->worker_cpus) {
				/*
				 * If uninstalled worker CPUs were specified,
				 * then return an error.  Otherwise copy the
				 * specified worker cpumask into the global
				 * worker cpumask for later reference.
				 */
				odp_cpumask_and(&check_mask, worker_mask,
						params->worker_cpus);
				if (odp_cpumask_equal(params->worker_cpus,
						      &check_mask)) {
					odp_cpumask_copy(worker_mask,
							 params->worker_cpus);
					worker_cpus_default = 0;
				} else {
					return -1;
				}
			}
		}

		/*
		 * Any caller-specified cpumasks have been validated
		 * and saved.  Now fill in any unspecified masks with
		 * 'best guess' default configurations.
		 * (Worker mask gets to allocate CPUs before control mask)
		 */
		if (worker_cpus_default)
			init_default_worker_cpumask(control_cpus_default);
		if (control_cpus_default)
			init_default_control_cpumask(worker_cpus_default);

		return 0;
	} else {
		return -1;
	}
}

int _odp_cpumask_term_global(void)
{
	return 0;
}
