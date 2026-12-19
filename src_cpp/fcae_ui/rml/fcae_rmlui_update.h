#pragma once
// The header's update pill: what it says, how it is coloured and what its hover
// text reads. The RmlUi elements are passed in and the poll result with them, so
// the headless harness can drive every state without linking the host.
#include "RmlUi/Core/Element.h"
#include "RmlUi/Core/Variant.h"
#include "fcae.h"
#include "fcae_ui/shared/update_status.h"
#include <string>

namespace fcae_rmlui_update {

/// The hover text: what the last check said, then what a press on the pill does.
inline std::string Title(fcae_update::State state, const FcaeUpdateInfo& info)
{
    // The core writes a sentence for every finished check ("Update available:
    // 1.6.1", "Up to date (1.6.0)", "Update check failed: HTTP 404").
    const std::string said = info.status_message;
    switch (state) {
    case fcae_update::State::Busy:
        return "Checking for updates";
    case fcae_update::State::Available:
        return (said.empty() ? std::string("A newer build is available") : said) + " -- press to view details";
    case fcae_update::State::Failed:
        return (said.empty() ? std::string("The last update check failed") : said) + " -- press to view details";
    case fcae_update::State::Latest:
        return (said.empty() ? std::string("Up to date") : said) + " -- press to check again";
    case fcae_update::State::Idle:
    default:
        return "No update check has run yet -- press to check for updates";
    }
}

/// Show one poll result on the pill. Either element may be null.
inline void Apply(Rml::Element* label, Rml::Element* pill, FcaeStatus status, const FcaeUpdateInfo& info)
{
    const fcae_update::State state = fcae_update::classify(status, info);
    const char* text = fcae_update::pill_label(state);
    if (label && label->GetInnerRML() != text) label->SetInnerRML(text);
    if (!pill) return;
    // One class per state, and only that class: the markup starts in `idle`,
    // and a stale class left behind would paint the pill in two colours.
    pill->SetClass("idle", state == fcae_update::State::Idle);
    pill->SetClass("busy", state == fcae_update::State::Busy);
    pill->SetClass("ok", state == fcae_update::State::Latest);
    pill->SetClass("new", state == fcae_update::State::Available);
    pill->SetClass("failed", state == fcae_update::State::Failed);

    const Rml::String title = Title(state, info);
    if (const Rml::Variant* current = pill->GetAttribute("title")) {
        Rml::String existing;
        if (current->GetInto(existing) && existing == title) return;
    }
    pill->SetAttribute("title", title);
}

} // namespace fcae_rmlui_update
