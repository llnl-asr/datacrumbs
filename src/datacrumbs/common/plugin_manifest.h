// SPDX-License-Identifier: MIT
#ifndef DATACRUMBS_COMMON_PLUGIN_MANIFEST_H
#define DATACRUMBS_COMMON_PLUGIN_MANIFEST_H

/*
 * The plugin manifest lists the plugins built into this DataCrumbs install and
 * the BPF programs each one provides, with their section names:
 *
 *   {"plugins": [{"name": "sys_io", "type": 17,
 *                 "programs": [{"name": "read_entry", "section": "ksyscall"}, ...]}]}
 *
 * The build writes it from the plugin objects (datacrumbs_plugin_manifest) and
 * installs it at DATACRUMBS_PLUGIN_MANIFEST. The probe manager checks custom
 * probe targets against it before signing.
 */

#include <json-c/json.h>

#include <map>
#include <optional>
#include <string>

namespace datacrumbs {

/// How a plugin program is attached, decided by its BPF section.
enum class CustomAttachKind { KPROBE, UPROBE, KSYSCALL };

/**
 * @brief Attach kind of a program with BPF section @p section.
 * @param section Section name, for example "uprobe", "kretprobe" or "ksyscall/read".
 * @param is_return Set to true when the section itself is a return probe.
 * @return The kind, or nullopt for sections runtime attach does not support.
 */
inline std::optional<CustomAttachKind> custom_attach_kind(const std::string& section,
                                                          bool* is_return) {
  const auto starts = [&](const char* prefix) { return section.rfind(prefix, 0) == 0; };
  *is_return = false;
  if (starts("kretsyscall")) {
    *is_return = true;
    return CustomAttachKind::KSYSCALL;
  }
  if (starts("ksyscall")) return CustomAttachKind::KSYSCALL;
  if (starts("kretprobe")) {
    *is_return = true;
    return CustomAttachKind::KPROBE;
  }
  if (starts("kprobe")) return CustomAttachKind::KPROBE;
  if (starts("uretprobe")) {
    *is_return = true;
    return CustomAttachKind::UPROBE;
  }
  if (starts("uprobe")) return CustomAttachKind::UPROBE;
  return std::nullopt;
}

/// Programs of one plugin: program name to BPF section name.
struct PluginManifestEntry {
  unsigned int type = 0;
  std::map<std::string, std::string> programs;
};

/**
 * @brief Read the plugin manifest at @p path.
 * @param error Set to a description when the manifest cannot be read.
 * @return Plugins by name; empty with @p error set on failure.
 */
inline std::map<std::string, PluginManifestEntry> load_plugin_manifest(const std::string& path,
                                                                       std::string* error) {
  std::map<std::string, PluginManifestEntry> plugins;
  json_object* root = json_object_from_file(path.c_str());
  if (root == nullptr) {
    *error = "cannot read plugin manifest " + path;
    return plugins;
  }
  json_object* list = nullptr;
  if (!json_object_object_get_ex(root, "plugins", &list) ||
      json_object_get_type(list) != json_type_array) {
    *error = "plugin manifest " + path + " has no 'plugins' array";
    json_object_put(root);
    return plugins;
  }
  const int count = json_object_array_length(list);
  for (int i = 0; i < count; ++i) {
    json_object* plugin = json_object_array_get_idx(list, i);
    json_object* name = nullptr;
    json_object* type = nullptr;
    json_object* programs = nullptr;
    if (!json_object_object_get_ex(plugin, "name", &name) ||
        !json_object_object_get_ex(plugin, "programs", &programs) ||
        json_object_get_type(programs) != json_type_array) {
      continue;
    }
    PluginManifestEntry entry;
    if (json_object_object_get_ex(plugin, "type", &type)) {
      entry.type = static_cast<unsigned int>(json_object_get_int(type));
    }
    const int program_count = json_object_array_length(programs);
    for (int p = 0; p < program_count; ++p) {
      json_object* program = json_object_array_get_idx(programs, p);
      json_object* program_name = nullptr;
      json_object* section = nullptr;
      if (json_object_object_get_ex(program, "name", &program_name) &&
          json_object_object_get_ex(program, "section", &section)) {
        entry.programs[json_object_get_string(program_name)] = json_object_get_string(section);
      }
    }
    plugins[json_object_get_string(name)] = std::move(entry);
  }
  json_object_put(root);
  return plugins;
}

}  // namespace datacrumbs

#endif  // DATACRUMBS_COMMON_PLUGIN_MANIFEST_H
