// SPDX-License-Identifier: MIT
// Build-time tool: writes the plugin manifest (see common/plugin_manifest.h).
//
// Usage: datacrumbs_plugin_manifest <output.json> <linked.bpf.o> [<name> <type> <object>... --]...
//
// A plugin's programs are the global functions defined in its own objects outside .text. Their
// section names are read from the linked object (datacrumbs.bpf.o): a plugin object on its own
// refers to maps it does not define, so libbpf cannot open it. Neither step loads anything, so
// this needs no privileges.
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <gelf.h>
#include <json-c/json.h>
#include <libelf.h>
#include <unistd.h>

#include <cstdio>
#include <map>
#include <string>
#include <vector>

static int libbpf_quiet(enum libbpf_print_level level, const char* format, va_list args) {
  if (level != LIBBPF_WARN) return 0;
  return vfprintf(stderr, format, args);
}

// Global functions defined in a BPF object outside .text: its programs.
static bool program_names(const char* path, std::vector<std::string>* names) {
  const int fd = open(path, O_RDONLY);
  if (fd < 0) return false;
  Elf* elf = elf_begin(fd, ELF_C_READ, nullptr);
  size_t shstrndx = 0;
  if (elf == nullptr || elf_getshdrstrndx(elf, &shstrndx) != 0) {
    if (elf) elf_end(elf);
    close(fd);
    return false;
  }
  Elf_Scn* scn = nullptr;
  while ((scn = elf_nextscn(elf, scn)) != nullptr) {
    GElf_Shdr shdr;
    if (gelf_getshdr(scn, &shdr) == nullptr || shdr.sh_type != SHT_SYMTAB) continue;
    Elf_Data* data = elf_getdata(scn, nullptr);
    const size_t count = shdr.sh_entsize ? shdr.sh_size / shdr.sh_entsize : 0;
    for (size_t i = 0; i < count; ++i) {
      GElf_Sym sym;
      if (gelf_getsym(data, static_cast<int>(i), &sym) == nullptr) continue;
      if (GELF_ST_TYPE(sym.st_info) != STT_FUNC || GELF_ST_BIND(sym.st_info) != STB_GLOBAL ||
          sym.st_shndx == SHN_UNDEF) {
        continue;
      }
      GElf_Shdr sym_shdr;
      Elf_Scn* sym_scn = elf_getscn(elf, sym.st_shndx);
      if (sym_scn == nullptr || gelf_getshdr(sym_scn, &sym_shdr) == nullptr) continue;
      const char* section = elf_strptr(elf, shstrndx, sym_shdr.sh_name);
      if (section == nullptr || std::string(section) == ".text") continue;
      names->push_back(elf_strptr(elf, shdr.sh_link, sym.st_name));
    }
  }
  elf_end(elf);
  close(fd);
  return true;
}

int main(int argc, char** argv) {
  if (argc < 3) {
    std::fprintf(stderr,
                 "usage: %s <output.json> <linked.bpf.o> [<name> <type> <object>... --]...\n",
                 argv[0]);
    return 2;
  }
  libbpf_set_print(libbpf_quiet);
  elf_version(EV_CURRENT);

  std::map<std::string, std::string> sections;
  struct bpf_object* linked = bpf_object__open_file(argv[2], nullptr);
  if (linked == nullptr) {
    std::fprintf(stderr, "cannot open linked BPF object %s\n", argv[2]);
    return 1;
  }
  struct bpf_program* prog = nullptr;
  bpf_object__for_each_program(prog, linked) {
    sections[bpf_program__name(prog)] = bpf_program__section_name(prog);
  }
  bpf_object__close(linked);

  json_object* plugins = json_object_new_array();
  int i = 3;
  while (i < argc) {
    if (i + 2 >= argc) {
      std::fprintf(stderr, "plugin '%s': expected <name> <type> <object>...\n", argv[i]);
      return 2;
    }
    const std::string name = argv[i++];
    const int type = std::stoi(argv[i++]);
    json_object* programs = json_object_new_array();
    for (; i < argc && std::string(argv[i]) != "--"; ++i) {
      std::vector<std::string> names;
      if (!program_names(argv[i], &names)) {
        std::fprintf(stderr, "plugin '%s': cannot read %s\n", name.c_str(), argv[i]);
        return 1;
      }
      for (const auto& program_name : names) {
        const auto it = sections.find(program_name);
        if (it == sections.end()) {
          std::fprintf(stderr, "plugin '%s': program %s is not in %s\n", name.c_str(),
                       program_name.c_str(), argv[2]);
          return 1;
        }
        json_object* program = json_object_new_object();
        json_object_object_add(program, "name", json_object_new_string(program_name.c_str()));
        json_object_object_add(program, "section", json_object_new_string(it->second.c_str()));
        json_object_array_add(programs, program);
      }
    }
    if (i < argc) ++i;  // skip "--"
    json_object* plugin = json_object_new_object();
    json_object_object_add(plugin, "name", json_object_new_string(name.c_str()));
    json_object_object_add(plugin, "type", json_object_new_int(type));
    json_object_object_add(plugin, "programs", programs);
    json_object_array_add(plugins, plugin);
  }
  json_object* root = json_object_new_object();
  json_object_object_add(root, "plugins", plugins);
  if (json_object_to_file_ext(argv[1], root, JSON_C_TO_STRING_PRETTY) != 0) {
    std::fprintf(stderr, "cannot write %s\n", argv[1]);
    return 1;
  }
  json_object_put(root);
  return 0;
}
