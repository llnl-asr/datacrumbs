// SPDX-License-Identifier: MIT
#include <datacrumbs/server/process/plugin_decoder.h>

namespace datacrumbs {

PluginDecoderRegistry& PluginDecoderRegistry::instance() {
  // Function-local so it exists before any registrar in another translation unit runs.
  static PluginDecoderRegistry registry;
  return registry;
}

void PluginDecoderRegistry::add(unsigned int type, const char* plugin, PluginDecoder decode) {
  auto [it, inserted] = entries_.try_emplace(type, Entry{plugin, decode});
  if (!inserted) {
    duplicates_.push_back("plugin '" + std::string(plugin) +
                          "' registered a second decoder for type " + std::to_string(type) +
                          " (first from '" + it->second.plugin + "'); the second one is ignored");
  }
}

const PluginDecoderRegistry::Entry* PluginDecoderRegistry::find(unsigned int type) const {
  auto it = entries_.find(type);
  return it == entries_.end() ? nullptr : &it->second;
}

std::vector<std::string> PluginDecoderRegistry::problems() const {
  std::vector<std::string> problems = duplicates_;
#define DATACRUMBS_CHECK_PLUGIN_DECODER(name, type)                                             \
  if (entries_.find(type) == entries_.end()) {                                                  \
    problems.push_back("plugin '" #name "' has no registered decoder; its events are dropped"); \
  }
  DATACRUMBS_PLUGIN_LIST(DATACRUMBS_CHECK_PLUGIN_DECODER)
#undef DATACRUMBS_CHECK_PLUGIN_DECODER
  return problems;
}

}  // namespace datacrumbs
