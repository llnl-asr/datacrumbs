// SPDX-License-Identifier: MIT
#ifndef DATACRUMBS_SERVER_PROCESS_PLUGIN_DECODER_H
#define DATACRUMBS_SERVER_PROCESS_PLUGIN_DECODER_H

/*
 * Userspace decoders for plugin events.
 *
 * A plugin's BPF programs write their own event struct to the ring buffer, with
 * `type` set to DATACRUMBS_PLUGIN_TYPE_<NAME> from the generated
 * <datacrumbs/plugins/plugin_types.h>. The server hands every event whose type
 * belongs to a plugin to the decoder registered for that plugin:
 *
 *   static datacrumbs::EventWithId* decode(const void* data, size_t size, uint64_t index) {
 *     if (size < sizeof(my_event_t)) return nullptr;
 *     const auto* event = static_cast<const my_event_t*>(data);
 *     auto* args = new DataCrumbsArgs();
 *     args->emplace("size", event->size);
 *     return datacrumbs::make_plugin_event(event, index, args);
 *   }
 *   DATACRUMBS_REGISTER_DECODER(my_plugin, decode);
 *
 * Decoder sources are compiled into the server only (datacrumbs_add_plugin's
 * DECODER argument); they never reach the BPF compile.
 */

#include <datacrumbs/common/constants.h>
#include <datacrumbs/common/data_structures.h>
#include <datacrumbs/common/typedefs.h>
#include <datacrumbs/plugins/plugin_types.h>
#include <datacrumbs/server/bpf/shared.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace datacrumbs {

/**
 * @brief Turn one raw plugin event into a trace event.
 * @param data Event bytes as read from the ring buffer.
 * @param size Number of bytes at @p data.
 * @param index Monotonic event index to give the trace event.
 * @return A newly allocated event, or nullptr to drop this record.
 */
using PluginDecoder = EventWithId* (*)(const void* data, size_t size, uint64_t index);

/**
 * @brief Decoders by plugin event type, filled by DATACRUMBS_REGISTER_DECODER at load time.
 */
class PluginDecoderRegistry {
 public:
  struct Entry {
    std::string plugin;
    PluginDecoder decode = nullptr;
  };

  static PluginDecoderRegistry& instance();

  /**
   * @brief Register @p decode for plugin @p plugin, whose events carry @p type.
   *
   * Runs during static initialization, so it only records: a second decoder for
   * the same type is kept aside and reported by problems().
   */
  void add(unsigned int type, const char* plugin, PluginDecoder decode);

  /** @return The decoder for @p type, or nullptr when no plugin registered one. */
  const Entry* find(unsigned int type) const;

  /**
   * @brief Describe registration problems: duplicate decoders, and plugins built
   *        into this server whose events have no decoder.
   */
  std::vector<std::string> problems() const;

  const std::unordered_map<unsigned int, Entry>& entries() const { return entries_; }

 private:
  std::unordered_map<unsigned int, Entry> entries_;
  std::vector<std::string> duplicates_;
};

/** @brief Registers a decoder from a namespace-scope static; see DATACRUMBS_REGISTER_DECODER. */
struct PluginDecoderRegistrar {
  PluginDecoderRegistrar(unsigned int type, const char* plugin, PluginDecoder decode) {
    PluginDecoderRegistry::instance().add(type, plugin, decode);
  }
};

/**
 * @brief Build a trace event from the header fields every plugin event starts with.
 * @param event Plugin event; its struct must begin with the datacrumbs_event_header_t fields.
 * @param index Index passed to the decoder.
 * @param args Decoded fields, owned by the returned event; may be nullptr.
 */
template <typename PluginEvent>
EventWithId* make_plugin_event(const PluginEvent* event, uint64_t index, DataCrumbsArgs* args) {
  return new EventWithId(NORMAL_EVENT, index, event->type, event->id, event->event_id, event->ts,
                         event->dur, args);
}

}  // namespace datacrumbs

/**
 * @brief Register @p fn as the decoder for plugin @p name (as given to datacrumbs_add_plugin).
 *
 * @p name is the plugin's name as written in its plugin.cmake, not quoted. A name
 * that is not a plugin of this build fails to compile.
 */
#define DATACRUMBS_REGISTER_DECODER(name, fn)                                             \
  static ::datacrumbs::PluginDecoderRegistrar datacrumbs_plugin_decoder_registrar_##name( \
      DATACRUMBS_PLUGIN_TYPE_OF_##name, #name, fn)

#endif  // DATACRUMBS_SERVER_PROCESS_PLUGIN_DECODER_H
