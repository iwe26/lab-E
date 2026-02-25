#define _POSIX_C_SOURCE 200809L

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_FILES 2
#define PATH_LEN 256

typedef struct {
	int fd;
	size_t size;
	void *map_start;
	char path[PATH_LEN];
	int is_used;
} ELF_File;

static ELF_File files[MAX_FILES];
static int debug_mode = 0;

/* Helper: Read a line safely from stdin */
static int read_line(char *buf, size_t n) {
	if (!fgets(buf, (int)n, stdin)) return 0;
	size_t len = strlen(buf);
	if (len > 0 && buf[len - 1] == '\n') buf[len - 1] = '\0';
	return 1;
}

struct fun_desc {
	const char *name;
	void (*fun)(void);
};

/* Generic callback type for iterating ELF files */
typedef void (*elf_handler)(ELF_File *file);

/* Generic Iterator: loops through all open files and calls handler on them */
static int foreach_elf(elf_handler handler) {
	int count = 0;
	for (int i = 0; i < MAX_FILES; i++) {
		if (files[i].is_used) {
			handler(&files[i]);
			count++;
		}
	}
	return count;
}

static void toggle_debug_mode(void);
static void examine_elf_file(void);
static void print_section_names(void);
static void print_symbols(void);
static void print_relocations(void);
static void check_files_for_merge(void);
static void merge_elf_files(void);
static void quit_program(void);

static struct fun_desc menu[] = {
	{"Toggle Debug Mode", toggle_debug_mode},
	{"Examine ELF File", examine_elf_file},
	{"Print Section Names", print_section_names},
	{"Print Symbols", print_symbols},
	{"Print Relocations", print_relocations},
	{"Check Files for Merge", check_files_for_merge},
	{"Merge ELF Files", merge_elf_files},
	{"Quit", quit_program},
	{NULL, NULL}
};

static void clear_mapping(ELF_File *file) {
	if (file->map_start && file->size > 0) {
		munmap(file->map_start, file->size);
	}
	if (file->fd >= 0) {
		close(file->fd);
	}
	file->fd = -1;
	file->size = 0;
	file->map_start = NULL;
	file->path[0] = '\0';
	file->is_used = 0;
}

static const char *data_encoding_str(unsigned char enc) {
	switch (enc) {
	case ELFDATA2LSB:
		return "2's complement, little endian";
	case ELFDATA2MSB:
		return "2's complement, big endian";
	case ELFDATANONE:
	default:
		return "Invalid data encoding";
	}
}

static int find_free_slot(void) {
	for (int i = 0; i < MAX_FILES; i++) {
		if (!files[i].is_used) {
			return i;
		}
	}
	return -1;
}

static int is_valid_elf(const Elf32_Ehdr *hdr) {
	return hdr->e_ident[EI_MAG0] == ELFMAG0 && hdr->e_ident[EI_MAG1] == ELFMAG1 &&
		   hdr->e_ident[EI_MAG2] == ELFMAG2 && hdr->e_ident[EI_MAG3] == ELFMAG3;
}

static void print_header_info(const ELF_File *file) {
	const Elf32_Ehdr *hdr = (const Elf32_Ehdr *)file->map_start;
	printf("Magic:   %c %c %c\n", hdr->e_ident[EI_MAG1], hdr->e_ident[EI_MAG2],
		   hdr->e_ident[EI_MAG3]);
	printf("Data:                             %s\n", data_encoding_str(hdr->e_ident[EI_DATA]));
	printf("Entry point address:              0x%x\n", hdr->e_entry);
	printf("Start of section headers:         %u (bytes into file)\n", hdr->e_shoff);
	printf("Number of section headers:        %u\n", hdr->e_shnum);
	printf("Size of section headers:          %u (bytes)\n", hdr->e_shentsize);
	printf("Start of program headers:         %u (bytes into file)\n", hdr->e_phoff);
	printf("Number of program headers:        %u\n", hdr->e_phnum);
	printf("Size of program headers:          %u (bytes)\n", hdr->e_phentsize);
}

static void toggle_debug_mode(void) {
	debug_mode = !debug_mode;
	fprintf(stderr, "Debug flag now %s\n", debug_mode ? "on" : "off");
}

static void examine_elf_file(void) {
	int slot = find_free_slot();
	if (slot < 0) {
		fprintf(stderr, "Error: maximum of %d open files reached\n", MAX_FILES);
		return;
	}

	char filename[PATH_LEN];
	printf("Enter ELF file name: ");
	if (!read_line(filename, sizeof(filename))) {
		fprintf(stderr, "Error: failed to read file name\n");
		return;
	}

	int fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		return;
	}

	struct stat st = {0};
	if (fstat(fd, &st) < 0) {
		perror("fstat");
		close(fd);
		return;
	}

	void *map = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (map == MAP_FAILED) {
		perror("mmap");
		close(fd);
		return;
	}

	files[slot].fd = fd;
	files[slot].size = (size_t)st.st_size;
	files[slot].map_start = map;
	files[slot].is_used = 1;
	strncpy(files[slot].path, filename, PATH_LEN - 1);
	files[slot].path[PATH_LEN - 1] = '\0';

	const Elf32_Ehdr *hdr = (const Elf32_Ehdr *)map;
	if (!is_valid_elf(hdr)) {
		fprintf(stderr, "Error: %s is not an ELF file\n", filename);
		clear_mapping(&files[slot]);
		return;
	}

	if (debug_mode) {
		fprintf(stderr, "Debug: mapped %s (slot %d), size %zu bytes\n", filename, slot,
				files[slot].size);
	}

	print_header_info(&files[slot]);
}


/* Helper: Get section name from ELF file */
static const char *get_section_name(const Elf32_Ehdr *ehdr, const Elf32_Shdr *shdr,
                                     const unsigned char *file_base) {
	if (ehdr->e_shstrndx == SHN_UNDEF || ehdr->e_shstrndx >= ehdr->e_shnum) {
		return "";
	}
	const Elf32_Shdr *shdr_base = (const Elf32_Shdr *)(file_base + ehdr->e_shoff);
	const Elf32_Shdr *shstrtab_hdr = &shdr_base[ehdr->e_shstrndx];
	const char *shstrtab = (const char *)(file_base + shstrtab_hdr->sh_offset);
	if (shdr->sh_name < shstrtab_hdr->sh_size) {
		return &shstrtab[shdr->sh_name];
	}
	return "";
}

/* Helper: Find section by name in ELF file */
static const Elf32_Shdr *find_section_by_name(const Elf32_Ehdr *ehdr,
                                               const unsigned char *file_base,
                                               const char *name) {
	const Elf32_Shdr *shdr_base = (const Elf32_Shdr *)(file_base + ehdr->e_shoff);
	for (Elf32_Half i = 0; i < ehdr->e_shnum; i++) {
		if (strcmp(get_section_name(ehdr, &shdr_base[i], file_base), name) == 0) {
			return &shdr_base[i];
		}
	}
	return NULL;
}


/* Callback function for printing section names */
static void do_print_sections(ELF_File *file) {
	const Elf32_Ehdr *ehdr = (const Elf32_Ehdr *)file->map_start;
	if (!is_valid_elf(ehdr)) {
		fprintf(stderr, "Error: file %s is not a valid ELF file\n", file->path);
		return;
	}

	if (debug_mode) {
		fprintf(stderr, "Debug: File %s: shoff=%u, shnum=%u, shstrndx=%u\n",
				file->path, ehdr->e_shoff, ehdr->e_shnum, ehdr->e_shstrndx);
	}

	printf("File %s\n", file->path);

	const Elf32_Shdr *shdr_base = (const Elf32_Shdr *)((unsigned char *)file->map_start + ehdr->e_shoff);
	for (Elf32_Half j = 0; j < ehdr->e_shnum; j++) {
		const char *section_name = get_section_name(ehdr, &shdr_base[j], (unsigned char *)file->map_start);
		printf("[%2u] %-20s 0x%08x 0x%08x 0x%08x %u\n", j, section_name, shdr_base[j].sh_addr,
				shdr_base[j].sh_offset, shdr_base[j].sh_size, shdr_base[j].sh_type);
	}
	printf("\n");
}

/* Wrapper for printing section names using foreach pattern */
static void print_section_names(void) {
	if (foreach_elf(do_print_sections) == 0) {
		fprintf(stderr, "Error: no files currently mapped\n");
	}
}

/* Callback function for printing symbols */
static void do_print_symbols(ELF_File *file) {
	const Elf32_Ehdr *ehdr = (const Elf32_Ehdr *)file->map_start;
	if (!is_valid_elf(ehdr)) {
		fprintf(stderr, "Error: file %s is not a valid ELF file\n", file->path);
		return;
	}

	const Elf32_Shdr *shdr_base = (const Elf32_Shdr *)((unsigned char *)file->map_start + ehdr->e_shoff);
	int file_has_symbols = 0;

	for (Elf32_Half s = 0; s < ehdr->e_shnum; s++) {
		const Elf32_Shdr *shdr = &shdr_base[s];

		if (shdr->sh_type != SHT_SYMTAB && shdr->sh_type != SHT_DYNSYM) {
			continue;
		}

		if (!file_has_symbols) {
			file_has_symbols = 1;
			printf("File %s\n", file->path);
		}

		Elf32_Sym *sym_tbl = NULL;
		char *str_tbl = NULL;
		int sym_count = 0;
		Elf32_Word strtab_size = 0;

		if (shdr->sh_link < ehdr->e_shnum) {
			const Elf32_Shdr *strtab_hdr = &shdr_base[shdr->sh_link];
			str_tbl = (char *)((unsigned char *)file->map_start + strtab_hdr->sh_offset);
			strtab_size = strtab_hdr->sh_size;
			sym_tbl = (Elf32_Sym *)((unsigned char *)file->map_start + shdr->sh_offset);
			sym_count = shdr->sh_size / shdr->sh_entsize;
		}

		if (debug_mode) {
			const char *symtab_name = get_section_name(ehdr, shdr, (unsigned char *)file->map_start);
			fprintf(stderr, "Debug: Symbol table '%s' at section[%u]\n", symtab_name, s);
			fprintf(stderr, "Debug: Symbol table size: %u bytes\n", shdr->sh_size);
			fprintf(stderr, "Debug: Number of symbols: %d\n", sym_count);
			fprintf(stderr, "Debug: Symbol entry size: %u bytes\n", shdr->sh_entsize);
			fprintf(stderr, "Debug: Associated string table size: %u bytes\n", strtab_size);
		}

		for (int sym_idx = 0; sym_idx < sym_count; sym_idx++) {
			Elf32_Sym *sym = &sym_tbl[sym_idx];
			const char *sym_name = "";
			
			/* Safely retrieve symbol name from string table */
			if (str_tbl && sym->st_name < strtab_size) {
				sym_name = &str_tbl[sym->st_name];
			}

			/* Get section name, handling special section indices */
			const char *sec_name = "";
			if (sym->st_shndx == SHN_UNDEF) {
				sec_name = "UND";
			} else if (sym->st_shndx == SHN_ABS) {
				sec_name = "ABS";
			} else if (sym->st_shndx == SHN_COMMON) {
				sec_name = "COM";
			} else if (sym->st_shndx < ehdr->e_shnum) {
				sec_name = get_section_name(ehdr, &shdr_base[sym->st_shndx], (unsigned char *)file->map_start);
			}

			printf("[%3d] 0x%08x %5u %-20s %s\n", sym_idx, sym->st_value, sym->st_shndx, sec_name, sym_name);
		}
		printf("\n");
	}

	if (!file_has_symbols) {
		fprintf(stderr, "Error: no symbol tables found in file %s\n", file->path);
	}
}

/* Wrapper for printing symbols using foreach pattern */
static void print_symbols(void) {
	if (foreach_elf(do_print_symbols) == 0) {
		fprintf(stderr, "Error: no files currently mapped\n");
	}
}

/* Callback function for printing relocations */
static void do_print_relocations(ELF_File *file) {
	const Elf32_Ehdr *ehdr = (const Elf32_Ehdr *)file->map_start;
	if (!is_valid_elf(ehdr)) {
		fprintf(stderr, "Error: file %s is not a valid ELF file\n", file->path);
		return;
	}

	const Elf32_Shdr *shdr_base = (const Elf32_Shdr *)((unsigned char *)file->map_start + ehdr->e_shoff);
	int file_has_relocations = 0;

	for (Elf32_Half s = 0; s < ehdr->e_shnum; s++) {
		const Elf32_Shdr *shdr = &shdr_base[s];

		if (shdr->sh_type != SHT_REL && shdr->sh_type != SHT_RELA) {
			continue;
		}

		if (!file_has_relocations) {
			file_has_relocations = 1;
			printf("File %s relocations\n", file->path);
		}

		Elf32_Sym *symtab = NULL;
		char *strtab = NULL;
		Elf32_Word strtab_size = 0;
		int num_relocs = shdr->sh_size / shdr->sh_entsize;

		if (shdr->sh_link < ehdr->e_shnum) {
			const Elf32_Shdr *symtab_hdr = &shdr_base[shdr->sh_link];
			symtab = (Elf32_Sym *)((unsigned char *)file->map_start + symtab_hdr->sh_offset);

			if (symtab_hdr->sh_link < ehdr->e_shnum) {
				const Elf32_Shdr *strtab_hdr = &shdr_base[symtab_hdr->sh_link];
				strtab = (char *)((unsigned char *)file->map_start + strtab_hdr->sh_offset);
				strtab_size = strtab_hdr->sh_size;
			}
		}

		if (debug_mode) {
			const char *reltab_name = get_section_name(ehdr, shdr, (unsigned char *)file->map_start);
			fprintf(stderr, "Debug: Relocation table '%s' at section[%u]\n", reltab_name, s);
			fprintf(stderr, "Debug: Relocation table size: %u bytes\n", shdr->sh_size);
			fprintf(stderr, "Debug: Number of relocations: %d\n", num_relocs);
			fprintf(stderr, "Debug: Relocation entry size: %u bytes\n", shdr->sh_entsize);
			fprintf(stderr, "Debug: Relocation type: %s\n", shdr->sh_type == SHT_REL ? "SHT_REL" : "SHT_RELA");
			if (shdr->sh_link < ehdr->e_shnum) {
				const Elf32_Shdr *symtab_hdr = &shdr_base[shdr->sh_link];
				int num_syms = symtab_hdr->sh_size / symtab_hdr->sh_entsize;
				fprintf(stderr, "Debug: Associated symbol table: section[%u], %d symbols\n", shdr->sh_link, num_syms);
				fprintf(stderr, "Debug: Associated string table size: %u bytes\n", strtab_size);
			}
		}

		Elf32_Rel *reltab = (Elf32_Rel *)((unsigned char *)file->map_start + shdr->sh_offset);

		for (int rel_idx = 0; rel_idx < num_relocs; rel_idx++) {
			Elf32_Rel *rel = &reltab[rel_idx];
			unsigned int sym_idx = ELF32_R_SYM(rel->r_info);
			unsigned int rel_type = ELF32_R_TYPE(rel->r_info);

			const char *sym_name = "";
			unsigned int size = 4;

			if (symtab && sym_idx < (shdr_base[shdr->sh_link].sh_size / shdr_base[shdr->sh_link].sh_entsize)) {
				Elf32_Sym *sym = &symtab[sym_idx];
				size = sym->st_size ? sym->st_size : 4;
				if (strtab && sym->st_name < strtab_size) {
					sym_name = &strtab[sym->st_name];
				}
			}

			printf("[%3d] 0x%08x %-20s %u %u\n", rel_idx, rel->r_offset, sym_name, size, rel_type);
		}
		printf("\n");
	}

	if (!file_has_relocations) {
		printf("File %s: No relocations\n", file->path);
	}
}

/* Wrapper for printing relocations using foreach pattern */
static void print_relocations(void) {
	if (foreach_elf(do_print_relocations) == 0) {
		fprintf(stderr, "Error: no files currently mapped\n");
	}
}

static void check_files_for_merge(void) {
	/* Check that exactly 2 files are open */
	int num_files = 0;
	int file_indices[MAX_FILES];
	for (int i = 0; i < MAX_FILES; i++) {
		if (files[i].is_used) {
			file_indices[num_files++] = i;
		}
	}

	if (num_files != 2) {
		fprintf(stderr, "Error: exactly 2 ELF files must be open for merge check\n");
		return;
	}

	int idx1 = file_indices[0];
	int idx2 = file_indices[1];

	const Elf32_Ehdr *ehdr1 = (const Elf32_Ehdr *)files[idx1].map_start;
	const Elf32_Ehdr *ehdr2 = (const Elf32_Ehdr *)files[idx2].map_start;

	if (!is_valid_elf(ehdr1) || !is_valid_elf(ehdr2)) {
		fprintf(stderr, "Error: invalid ELF files\n");
		return;
	}

	/* Find symbol tables in each file */
	const Elf32_Shdr *shdr_base1 = (const Elf32_Shdr *)((unsigned char *)files[idx1].map_start + ehdr1->e_shoff);
	const Elf32_Shdr *shdr_base2 = (const Elf32_Shdr *)((unsigned char *)files[idx2].map_start + ehdr2->e_shoff);

	const Elf32_Shdr *symtab_hdr1 = NULL;
	const Elf32_Shdr *symtab_hdr2 = NULL;
	Elf32_Half symtab_idx1 = 0;
	Elf32_Half symtab_idx2 = 0;

	/* Find SYMTAB in file 1 */
	for (Elf32_Half s = 0; s < ehdr1->e_shnum; s++) {
		if (shdr_base1[s].sh_type == SHT_SYMTAB) {
			if (symtab_hdr1 != NULL) {
				fprintf(stderr, "Feature not supported: multiple symbol tables in file 1\n");
				return;
			}
			symtab_hdr1 = &shdr_base1[s];
			symtab_idx1 = s;
		}
	}

	/* Find SYMTAB in file 2 */
	for (Elf32_Half s = 0; s < ehdr2->e_shnum; s++) {
		if (shdr_base2[s].sh_type == SHT_SYMTAB) {
			if (symtab_hdr2 != NULL) {
				fprintf(stderr, "Feature not supported: multiple symbol tables in file 2\n");
				return;
			}
			symtab_hdr2 = &shdr_base2[s];
			symtab_idx2 = s;
		}
	}

	if (!symtab_hdr1 || !symtab_hdr2) {
		fprintf(stderr, "Error: one or both files missing symbol table\n");
		return;
	}

	/* Get symbol tables and their string tables */
	const Elf32_Sym *symtab1 = (const Elf32_Sym *)((unsigned char *)files[idx1].map_start + symtab_hdr1->sh_offset);
	const Elf32_Sym *symtab2 = (const Elf32_Sym *)((unsigned char *)files[idx2].map_start + symtab_hdr2->sh_offset);
	int num_syms1 = symtab_hdr1->sh_size / symtab_hdr1->sh_entsize;
	int num_syms2 = symtab_hdr2->sh_size / symtab_hdr2->sh_entsize;

	const char *strtab1 = NULL;
	const char *strtab2 = NULL;
	if (symtab_hdr1->sh_link < ehdr1->e_shnum) {
		const Elf32_Shdr *strtab_hdr = &shdr_base1[symtab_hdr1->sh_link];
		strtab1 = (const char *)((unsigned char *)files[idx1].map_start + strtab_hdr->sh_offset);
	}
	if (symtab_hdr2->sh_link < ehdr2->e_shnum) {
		const Elf32_Shdr *strtab_hdr = &shdr_base2[symtab_hdr2->sh_link];
		strtab2 = (const char *)((unsigned char *)files[idx2].map_start + strtab_hdr->sh_offset);
	}

	if (debug_mode) {
		fprintf(stderr, "Debug: Checking merge of %s (symtab[%u]: %d symbols) and %s (symtab[%u]: %d symbols)\n",
				files[idx1].path, symtab_idx1, num_syms1, files[idx2].path, symtab_idx2, num_syms2);
	}

	int errors_found = 0;

	/* Check each symbol in file 1 */
	for (int i = 1; i < num_syms1; i++) {
		const Elf32_Sym *sym1 = &symtab1[i];
		const char *sym1_name = "";
		if (strtab1 && sym1->st_name < 65536) {
			sym1_name = &strtab1[sym1->st_name];
		}

		/* Skip symbol if it has an empty name */
		if (!sym1_name || sym1_name[0] == '\0') {
			continue;
		}

		if (debug_mode) {
			fprintf(stderr, "Debug: File1 symbol[%d]: name='%s', shndx=%u\n", i, sym1_name, sym1->st_shndx);
		}

		/* Search for this symbol in file 2 */
		const Elf32_Sym *sym2_match = NULL;
		for (int j = 1; j < num_syms2; j++) {
			const Elf32_Sym *sym2 = &symtab2[j];
			const char *sym2_name = "";
			if (strtab2 && sym2->st_name < 65536) {
				sym2_name = &strtab2[sym2->st_name];
			}
			if (strcmp(sym1_name, sym2_name) == 0) {
				sym2_match = sym2;
				break;
			}
		}

		/* Check for conflicts */
		int sym1_defined = (sym1->st_shndx != SHN_UNDEF);
		int sym2_defined = (sym2_match && sym2_match->st_shndx != SHN_UNDEF);

		if (!sym1_defined && (!sym2_match || !sym2_defined)) {
			/* Symbol undefined in file1 and either not found or undefined in file2 */
			printf("Symbol %s undefined\n", sym1_name);
			errors_found = 1;
		} else if (sym1_defined && sym2_match && sym2_defined) {
			/* Symbol multiply defined */
			printf("Symbol %s multiply defined\n", sym1_name);
			errors_found = 1;
		}
	}

	/* Check each symbol in file 2 */
	for (int i = 1; i < num_syms2; i++) {
		const Elf32_Sym *sym2 = &symtab2[i];
		const char *sym2_name = "";
		if (strtab2 && sym2->st_name < 65536) {
			sym2_name = &strtab2[sym2->st_name];
		}

		/* Skip symbol if it has an empty name */
		if (!sym2_name || sym2_name[0] == '\0') {
			continue;
		}

		if (debug_mode) {
			fprintf(stderr, "Debug: File2 symbol[%d]: name='%s', shndx=%u\n", i, sym2_name, sym2->st_shndx);
		}

		/* Search for this symbol in file 1 */
		const Elf32_Sym *sym1_match = NULL;
		for (int j = 1; j < num_syms1; j++) {
			const Elf32_Sym *sym1 = &symtab1[j];
			const char *sym1_name = "";
			if (strtab1 && sym1->st_name < 65536) {
				sym1_name = &strtab1[sym1->st_name];
			}
			if (strcmp(sym2_name, sym1_name) == 0) {
				sym1_match = sym1;
				break;
			}
		}

		/* Check for conflicts */
		int sym2_defined = (sym2->st_shndx != SHN_UNDEF);
		int sym1_defined = (sym1_match && sym1_match->st_shndx != SHN_UNDEF);

		if (!sym2_defined && (!sym1_match || !sym1_defined)) {
			/* Symbol undefined in file2 and either not found or undefined in file1 */
			printf("Symbol %s undefined\n", sym2_name);
			errors_found = 1;
		} else if (sym2_defined && sym1_match && sym1_defined) {
			/* Symbol multiply defined */
			printf("Symbol %s multiply defined\n", sym2_name);
			errors_found = 1;
		}
	}

	if (!errors_found) {
		printf("Files are compatible for merging\n");
	}
}

static void merge_elf_files(void) {
	/* Check that exactly 2 files are open */
	int num_files = 0, idx1 = -1, idx2 = -1;
	for (int i = 0; i < MAX_FILES; i++) {
		if (files[i].is_used) {
			if (num_files == 0) idx1 = i;
			else idx2 = i;
			num_files++;
		}
	}

	if (num_files != 2) {
		fprintf(stderr, "Error: exactly 2 ELF files must be open for merge\n");
		return;
	}

	const Elf32_Ehdr *ehdr1 = (const Elf32_Ehdr *)files[idx1].map_start;
	const Elf32_Ehdr *ehdr2 = (const Elf32_Ehdr *)files[idx2].map_start;

	if (!is_valid_elf(ehdr1) || !is_valid_elf(ehdr2)) {
		fprintf(stderr, "Error: invalid ELF files\n");
		return;
	}

	/* Create output file */
	int out_fd = open("out.ro", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out_fd < 0) {
		perror("Error creating out.ro");
		return;
	}

	/* Copy ELF header from file 1 (will update e_shoff later) */
	Elf32_Ehdr out_ehdr = *ehdr1;
	if (write(out_fd, &out_ehdr, sizeof(Elf32_Ehdr)) != sizeof(Elf32_Ehdr)) {
		perror("Error writing ELF header");
		close(out_fd);
		return;
	}

	/* Get section header tables from both files */
	const Elf32_Shdr *shdr_base1 = (const Elf32_Shdr *)((unsigned char *)files[idx1].map_start + ehdr1->e_shoff);

	/* Create merged section header table in memory (copy from file 1) */
	Elf32_Shdr *merged_shdrs = malloc(ehdr1->e_shnum * sizeof(Elf32_Shdr));
	if (!merged_shdrs) {
		fprintf(stderr, "Error: failed to allocate section header table\n");
		close(out_fd);
		return;
	}
	memcpy(merged_shdrs, shdr_base1, ehdr1->e_shnum * sizeof(Elf32_Shdr));

	if (debug_mode) {
		fprintf(stderr, "Debug: Merging %s and %s into out.ro\n", files[idx1].path, files[idx2].path);
		fprintf(stderr, "Debug: File 1 has %u sections\n", ehdr1->e_shnum);
	}

	/* Process each section */
	for (Elf32_Half i = 0; i < ehdr1->e_shnum; i++) {
		const Elf32_Shdr *shdr1 = &shdr_base1[i];
		const char *sec_name = get_section_name(ehdr1, shdr1, (unsigned char *)files[idx1].map_start);

		/* Skip processing for NULL section (section 0) */
		if (i == 0) {
			if (debug_mode) {
				fprintf(stderr, "Debug: Section[0] NULL: keeping offset=0, size=0\n");
			}
			continue;
		}

		/* Track current file offset */
		off_t current_offset = lseek(out_fd, 0, SEEK_CUR);
		if (current_offset < 0) {
			perror("Error getting file offset");
			free(merged_shdrs);
			close(out_fd);
			return;
		}

		merged_shdrs[i].sh_offset = (Elf32_Off)current_offset;

		/* Determine if this is a mergeable section */
		int is_mergeable = (strcmp(sec_name, ".text") == 0 || 
		                    strcmp(sec_name, ".data") == 0 || 
		                    strcmp(sec_name, ".rodata") == 0);

		if (debug_mode) {
			fprintf(stderr, "Debug: Section[%u] %s: offset=0x%x, size=%u, mergeable=%d\n",
					i, sec_name, merged_shdrs[i].sh_offset, shdr1->sh_size, is_mergeable);
		}

		if (is_mergeable) {
			/* Write section from file 1 */
			const unsigned char *sec_data1 = (unsigned char *)files[idx1].map_start + shdr1->sh_offset;
			if (write(out_fd, sec_data1, shdr1->sh_size) != (ssize_t)shdr1->sh_size) {
				perror("Error writing section from file 1");
				free(merged_shdrs);
				close(out_fd);
				return;
			}

			/* Find and append corresponding section from file 2 */
			const Elf32_Shdr *shdr2 = find_section_by_name(ehdr2, (unsigned char *)files[idx2].map_start, sec_name);
			if (shdr2 && shdr2->sh_size > 0) {
				const unsigned char *sec_data2 = (unsigned char *)files[idx2].map_start + shdr2->sh_offset;
				if (write(out_fd, sec_data2, shdr2->sh_size) != (ssize_t)shdr2->sh_size) {
					perror("Error writing section from file 2");
					free(merged_shdrs);
					close(out_fd);
					return;
				}
				merged_shdrs[i].sh_size = shdr1->sh_size + shdr2->sh_size;

				if (debug_mode) {
					fprintf(stderr, "Debug: Merged section %s: file1_size=%u + file2_size=%u = %u\n",
							sec_name, shdr1->sh_size, shdr2->sh_size, merged_shdrs[i].sh_size);
				}
			} else {
				merged_shdrs[i].sh_size = shdr1->sh_size;
			}
		} else {
			/* Non-mergeable section: copy from file 1 as-is */
			if (shdr1->sh_type != SHT_NOBITS && shdr1->sh_size > 0) {
				const unsigned char *sec_data1 = (unsigned char *)files[idx1].map_start + shdr1->sh_offset;
				if (write(out_fd, sec_data1, shdr1->sh_size) != (ssize_t)shdr1->sh_size) {
					perror("Error writing non-mergeable section");
					free(merged_shdrs);
					close(out_fd);
					return;
				}
			}
			merged_shdrs[i].sh_size = shdr1->sh_size;
		}
	}

	/* Write section header table */
	off_t shdr_offset = lseek(out_fd, 0, SEEK_CUR);
	if (shdr_offset < 0) {
		perror("Error getting section header table offset");
		free(merged_shdrs);
		close(out_fd);
		return;
	}

	size_t shdr_table_size = ehdr1->e_shnum * sizeof(Elf32_Shdr);
	if (write(out_fd, merged_shdrs, shdr_table_size) != (ssize_t)shdr_table_size) {
		perror("Error writing section header table");
		free(merged_shdrs);
		close(out_fd);
		return;
	}

	if (debug_mode) {
		fprintf(stderr, "Debug: Section header table written at offset 0x%lx\n", (long)shdr_offset);
	}

	free(merged_shdrs);

	/* Update e_shoff in ELF header */
	out_ehdr.e_shoff = (Elf32_Off)shdr_offset;
	if (lseek(out_fd, 0, SEEK_SET) < 0) {
		perror("Error seeking to ELF header");
		close(out_fd);
		return;
	}
	if (write(out_fd, &out_ehdr, sizeof(Elf32_Ehdr)) != sizeof(Elf32_Ehdr)) {
		perror("Error updating ELF header");
		close(out_fd);
		return;
	}

	close(out_fd);
	printf("Merged ELF file written to out.ro\n");

	if (debug_mode) {
		fprintf(stderr, "Debug: Merge complete, e_shoff updated to 0x%x\n", out_ehdr.e_shoff);
	}
}

/* Callback for cleanup */
static void do_cleanup(ELF_File *file) {
	clear_mapping(file);
}

static void quit_program(void) {
	if (debug_mode) {
		fprintf(stderr, "quitting\n");
	}
	foreach_elf(do_cleanup);
	exit(0);
}

int main(void) {
	for (int i = 0; i < MAX_FILES; i++) {
		files[i].fd = -1;
		files[i].size = 0;
		files[i].map_start = NULL;
		files[i].path[0] = '\0';
	}

	while (1) {
		if (debug_mode) {
			fprintf(stderr, "Debug: active slots ->");
			for (int i = 0; i < MAX_FILES; i++) {
				fprintf(stderr, " [%d]%s", i, files[i].fd >= 0 ? files[i].path : "-");
			}
			fprintf(stderr, "\n");
		}

		printf("Choose action:\n");
		for (int i = 0; menu[i].name != NULL; i++) {
			printf("%d-%s\n", i, menu[i].name);
		}

		char input[32];
		if (!fgets(input, sizeof(input), stdin)) {
			break;
		}

		int choice = -1;
		if (sscanf(input, "%d", &choice) != 1) {
			printf("Invalid input\n");
			continue;
		}

		if (choice >= 0 && menu[choice].fun != NULL) {
			menu[choice].fun();
		} else {
			printf("Not within bounds\n");
		}
	}

	quit_program();
	return 0;
}
