/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2013-2018 Linaro Limited
 */

#ifndef ODP_SYSINFO_INTERNAL_H_
#define ODP_SYSINFO_INTERNAL_H_

#ifdef __cplusplus
extern "C" {
#endif

#include <odp/api/hints.h>
#include <odp_global_data.h>
#include <odp_debug_internal.h>
#include <odp_string_internal.h>
#include <inttypes.h>
#include <string.h>

int _odp_cpuinfo_parser(FILE *file, system_info_t *sysinfo);
uint64_t odp_cpu_arch_hz_current(int id);
void _odp_sys_info_print_arch(void);

static inline int _odp_cpu_id_to_idx(const system_info_t *sysinfo, int id)
{
	if (odp_unlikely(id < 0 || (size_t)id >= ODP_CPUMASK_SIZE))
		return -1;

	return sysinfo->cpu_id_to_idx[id];
}

static inline int _odp_dummy_cpuinfo(system_info_t *sysinfo)
{
	uint64_t cpu_hz_max = sysinfo->default_cpu_hz_max;
	int cpu, idx;

	sysinfo->cpu_arch = ODP_CPU_ARCH_UNKNOWN;

	_ODP_WARN("Use dummy values for freq and model string\n");

	for (cpu = 0; cpu < (int)ODP_CPUMASK_SIZE; cpu++) {
		idx = sysinfo->cpu_id_to_idx[cpu];
		if (idx < 0)
			continue;

		_ODP_WARN("CPU[%i] uses default max frequency of "
			  "%" PRIu64 " Hz from config file\n", cpu, cpu_hz_max);
		sysinfo->cpu_hz_max[idx] = cpu_hz_max;
		_odp_strcpy(sysinfo->model_str[idx], "UNKNOWN", MODEL_STR_SIZE);
	}

	return 0;
}

#ifdef __cplusplus
}
#endif

#endif
