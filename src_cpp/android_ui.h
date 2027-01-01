#pragma once
#include <string>
#include "fcae.h"
#include "ui_render.h"

const std::string& android_ui_data_dir();
FcaeStatus android_ui_initialize_runtime();
void android_ui_command(const char* action, const std::string& payload = {});
std::string android_log_file_path();
void android_ui_save_session(bool connect);
void android_ui_telemetry(FcaeTelemetry& telemetry);
bool android_ui_paused();

void android_ui_flush_settings();

void android_ui_wake();

void android_ui_render_controls();
void android_ui_render_routing(float width = -1.0f);
void android_ui_render_app_picker();

void android_ui_horizontal_drag_item();
bool android_ui_is_scrolling();

void android_app_routing_open();
UiAppRoutingSnapshot android_app_routing_snapshot();
bool android_app_routing_mode(int mode);
bool android_app_routing_toggle(const std::string& id);
bool android_app_routing_add(const std::string& id);
bool android_app_routing_control(bool tile, bool enabled);
