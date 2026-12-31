/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026 Nokia
 */

#include <odp_posix_extensions.h>

#include <odp/api/align.h>
#include <odp/api/shared_memory.h>
#include <odp/api/system_info.h>

#include <odp_debug_internal.h>
#include <odp_init_internal.h>
#include <odp_macros_internal.h>
#include <odp_shm_internal.h>
#include <odp_string_internal.h>

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

/* Maximum number of reservations. Every chunk holds at least one reservation,
 * so this is also the maximum number of chunks. */
#define PERM_MAX_ALLOCS 1024

/* Minimum chunk size when huge pages are not used */
#define PERM_NORMAL_CHUNK_SIZE (256 * 1024)

typedef struct {
	uint8_t *base;
	uint64_t len;
	uint64_t used;
	bool huge;
} perm_chunk_t;

typedef struct {
	char name[ODP_SHM_NAME_LEN];
	void *addr;
	uint64_t size;
	int chunk;
} perm_alloc_t;

static struct {
	bool open;
	bool huge_warned;
	int num_chunks;
	int num_allocs;
	perm_chunk_t chunk[PERM_MAX_ALLOCS];
	perm_alloc_t alloc[PERM_MAX_ALLOCS];
} perm;

static void *map_chunk(uint64_t len, int extra_flags)
{
	void *addr = mmap(NULL, len, PROT_READ | PROT_WRITE,
			  MAP_SHARED | MAP_ANONYMOUS | MAP_POPULATE | extra_flags, -1, 0);

	return addr == MAP_FAILED ? NULL : addr;
}

/*
 * Create a new chunk with room for a reservation of 'size' bytes. Use default
 * size huge pages when available, otherwise normal pages.
 */
static perm_chunk_t *new_chunk(uint64_t size)
{
	const uint64_t hp_size = odp_sys_huge_page_size();
	perm_chunk_t *chunk = &perm.chunk[perm.num_chunks];
	uint64_t len = 0;
	void *addr = NULL;
	bool huge = false;

	if (hp_size) {
		len = _ODP_ROUNDUP_ALIGN(size, hp_size);
		addr = map_chunk(len, MAP_HUGETLB);
		huge = addr != NULL;

		if (!huge && !perm.huge_warned) {
			_ODP_WARN("Permanent shm: huge page mmap failed (%s), "
				  "falling back to normal pages\n", strerror(errno));
			perm.huge_warned = true;
		}
	}

	if (addr == NULL) {
		len = _ODP_ROUNDUP_ALIGN(_ODP_MAX(size, (uint64_t)PERM_NORMAL_CHUNK_SIZE),
					 odp_sys_page_size());
		addr = map_chunk(len, 0);
	}

	if (addr == NULL) {
		_ODP_ERR("Permanent shm chunk mmap failed (len %" PRIu64 "): %s\n",
			 len, strerror(errno));
		return NULL;
	}

	chunk->base = addr;
	chunk->len = len;
	chunk->used = 0;
	chunk->huge = huge;
	perm.num_chunks++;

	return chunk;
}

/* Return the first chunk that has room for the reservation, or a new chunk */
static perm_chunk_t *get_chunk(uint64_t size)
{
	for (int i = 0; i < perm.num_chunks; i++) {
		perm_chunk_t *chunk = &perm.chunk[i];

		if (size <= chunk->len - _ODP_ROUNDUP_CACHE_LINE(chunk->used))
			return chunk;
	}

	return new_chunk(size);
}

void *_odp_shm_reserve_permanent(const char *name, uint64_t size, uint32_t flags)
{
	perm_chunk_t *chunk;
	perm_alloc_t *alloc;
	uint64_t offset;

	if (name == NULL)
		name = "";

	if (!perm.open) {
		_ODP_ERR("Permanent shm reserve allowed only during odp_init_global() (%s)\n",
			 name);
		return NULL;
	}

	if (size == 0 || flags) {
		_ODP_ERR("Bad size %" PRIu64 " or flags 0x%" PRIx32 " (%s)\n", size, flags, name);
		return NULL;
	}

	if (perm.num_allocs >= PERM_MAX_ALLOCS) {
		_ODP_ERR("Out of permanent shm reservations (max %d)\n", PERM_MAX_ALLOCS);
		return NULL;
	}

	chunk = get_chunk(size);
	if (chunk == NULL) {
		_ODP_ERR("Permanent shm reserve failed (%s, size %" PRIu64 ")\n", name, size);
		return NULL;
	}

	offset = _ODP_ROUNDUP_CACHE_LINE(chunk->used);
	chunk->used = offset + size;

	alloc = &perm.alloc[perm.num_allocs++];
	_odp_strcpy(alloc->name, name, ODP_SHM_NAME_LEN);
	alloc->addr = chunk->base + offset;
	alloc->size = size;
	alloc->chunk = chunk - perm.chunk;

	_ODP_DBG("Permanent shm '%s': %" PRIu64 " bytes at %p\n", name, size, alloc->addr);

	return alloc->addr;
}

int _odp_shm_permanent_init_global(void)
{
	memset(&perm, 0, sizeof(perm));
	perm.open = true;

	return 0;
}

void _odp_shm_permanent_init_global_done(void)
{
	perm.open = false;
}

int _odp_shm_permanent_term_global(void)
{
	int ret = 0;

	for (int i = 0; i < perm.num_chunks; i++) {
		if (munmap(perm.chunk[i].base, perm.chunk[i].len)) {
			_ODP_ERR("Permanent shm chunk %d munmap failed: %s\n", i, strerror(errno));
			ret = -1;
		}
	}

	return ret;
}

int32_t _odp_shm_permanent_meminfo(odp_system_memblock_t memblock[], int32_t num, int32_t max_num,
				   uint64_t *mapped, uint64_t *overhead)
{
	for (int i = 0; i < perm.num_chunks; i++) {
		const perm_chunk_t *chunk = &perm.chunk[i];
		const uint64_t lost = chunk->len - chunk->used;

		if (num < max_num) {
			odp_system_memblock_t *mb = &memblock[num];

			_odp_snprint(mb->name, ODP_SYSTEM_MEMBLOCK_NAME_LEN,
				     "_odp_shm_permanent_%d", i);
			mb->addr = (uintptr_t)chunk->base;
			mb->used = chunk->len;
			mb->overhead = lost;
			mb->page_size = chunk->huge ? odp_sys_huge_page_size() :
						      odp_sys_page_size();
		}

		*mapped += chunk->len;
		*overhead += lost;
		num++;
	}

	return num;
}

void _odp_shm_permanent_print(void)
{
	_ODP_PRINT_BUFFERING_START();

	_ODP_PRINT("Permanent shm: %d reservations in %d chunks\n",
		   perm.num_allocs, perm.num_chunks);

	for (int i = 0; i < perm.num_chunks; i++) {
		const perm_chunk_t *chunk = &perm.chunk[i];

		_ODP_PRINT("  chunk %d: %p, len %" PRIu64 ", used %" PRIu64 ", %s pages\n",
			   i, (void *)chunk->base, chunk->len, chunk->used,
			   chunk->huge ? "huge" : "normal");
	}

	for (int i = 0; i < perm.num_allocs; i++) {
		const perm_alloc_t *alloc = &perm.alloc[i];

		_ODP_PRINT("  %-32s %p %" PRIu64 ", chunk %d\n",
			   alloc->name, alloc->addr, alloc->size, alloc->chunk);
	}

	_ODP_PRINT("\n");

	_ODP_PRINT_BUFFERING_STOP();
}
