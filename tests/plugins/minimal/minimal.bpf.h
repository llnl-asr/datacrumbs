// SPDX-License-Identifier: MIT
#ifndef DATACRUMBS_TESTS_PLUGINS_MINIMAL_BPF_H
#define DATACRUMBS_TESTS_PLUGINS_MINIMAL_BPF_H

/* Starts with the datacrumbs_event_header_t fields, as every plugin event must. */
struct minimal_event_t {
  unsigned int type;
  unsigned long long id;
  unsigned long long event_id;
  unsigned long long ts;
  unsigned long long dur;
  unsigned long long arg0;
};

#endif  // DATACRUMBS_TESTS_PLUGINS_MINIMAL_BPF_H
