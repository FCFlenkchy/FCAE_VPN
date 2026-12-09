#pragma once
#include <algorithm>
#include <cctype>
#include <string>
#include <unordered_map>
#include "fonts/emoji/flag_map.h"

namespace RegionUi {
inline const std::unordered_map<std::string, const char*>& countries() {
    static const std::unordered_map<std::string, const char*> kCountryNames = {
        {"AD", "Andorra"},
        {"AE", "United Arab Emirates"},
        {"AF", "Afghanistan"},
        {"AG", "Antigua and Barbuda"},
        {"AI", "Anguilla"},
        {"AL", "Albania"},
        {"AM", "Armenia"},
        {"AO", "Angola"},
        {"AQ", "Antarctica"},
        {"AR", "Argentina"},
        {"AS", "American Samoa"},
        {"AT", "Austria"},
        {"AU", "Australia"},
        {"AW", "Aruba"},
        {"AX", "Åland Islands"},
        {"AZ", "Azerbaijan"},
        {"BA", "Bosnia and Herzegovina"},
        {"BB", "Barbados"},
        {"BD", "Bangladesh"},
        {"BE", "Belgium"},
        {"BF", "Burkina Faso"},
        {"BG", "Bulgaria"},
        {"BH", "Bahrain"},
        {"BI", "Burundi"},
        {"BJ", "Benin"},
        {"BL", "Saint Barthélemy"},
        {"BM", "Bermuda"},
        {"BN", "Brunei"},
        {"BO", "Bolivia"},
        {"BQ", "Caribbean Netherlands"},
        {"BR", "Brazil"},
        {"BS", "Bahamas"},
        {"BT", "Bhutan"},
        {"BV", "Bouvet Island"},
        {"BW", "Botswana"},
        {"BY", "Belarus"},
        {"BZ", "Belize"},
        {"CA", "Canada"},
        {"CC", "Cocos (Keeling) Islands"},
        {"CD", "Congo (DRC)"},
        {"CF", "Central African Republic"},
        {"CG", "Congo (Republic)"},
        {"CH", "Switzerland"},
        {"CI", "Côte d'Ivoire"},
        {"CK", "Cook Islands"},
        {"CL", "Chile"},
        {"CM", "Cameroon"},
        {"CN", "China"},
        {"CO", "Colombia"},
        {"CR", "Costa Rica"},
        {"CU", "Cuba"},
        {"CV", "Cape Verde"},
        {"CW", "Curaçao"},
        {"CX", "Christmas Island"},
        {"CY", "Cyprus"},
        {"CZ", "Czechia"},
        {"DE", "Germany"},
        {"DJ", "Djibouti"},
        {"DK", "Denmark"},
        {"DM", "Dominica"},
        {"DO", "Dominican Republic"},
        {"DZ", "Algeria"},
        {"EC", "Ecuador"},
        {"EE", "Estonia"},
        {"EG", "Egypt"},
        {"EH", "Western Sahara"},
        {"ER", "Eritrea"},
        {"ES", "Spain"},
        {"ET", "Ethiopia"},
        {"FI", "Finland"},
        {"FJ", "Fiji"},
        {"FK", "Falkland Islands"},
        {"FM", "Micronesia"},
        {"FO", "Faroe Islands"},
        {"FR", "France"},
        {"GA", "Gabon"},
        {"GB", "United Kingdom"},
        {"GD", "Grenada"},
        {"GE", "Georgia"},
        {"GF", "French Guiana"},
        {"GG", "Guernsey"},
        {"GH", "Ghana"},
        {"GI", "Gibraltar"},
        {"GL", "Greenland"},
        {"GM", "Gambia"},
        {"GN", "Guinea"},
        {"GP", "Guadeloupe"},
        {"GQ", "Equatorial Guinea"},
        {"GR", "Greece"},
        {"GS", "South Georgia"},
        {"GT", "Guatemala"},
        {"GU", "Guam"},
        {"GW", "Guinea-Bissau"},
        {"GY", "Guyana"},
        {"HK", "Hong Kong"},
        {"HM", "Heard and McDonald Islands"},
        {"HN", "Honduras"},
        {"HR", "Croatia"},
        {"HT", "Haiti"},
        {"HU", "Hungary"},
        {"ID", "Indonesia"},
        {"IE", "Ireland"},
        {"IL", "Israel"},
        {"IM", "Isle of Man"},
        {"IN", "India"},
        {"IO", "British Indian Ocean Territory"},
        {"IQ", "Iraq"},
        {"IR", "Iran"},
        {"IS", "Iceland"},
        {"IT", "Italy"},
        {"JE", "Jersey"},
        {"JM", "Jamaica"},
        {"JO", "Jordan"},
        {"JP", "Japan"},
        {"KE", "Kenya"},
        {"KG", "Kyrgyzstan"},
        {"KH", "Cambodia"},
        {"KI", "Kiribati"},
        {"KM", "Comoros"},
        {"KN", "Saint Kitts and Nevis"},
        {"KP", "North Korea"},
        {"KR", "South Korea"},
        {"KW", "Kuwait"},
        {"KY", "Cayman Islands"},
        {"KZ", "Kazakhstan"},
        {"LA", "Laos"},
        {"LB", "Lebanon"},
        {"LC", "Saint Lucia"},
        {"LI", "Liechtenstein"},
        {"LK", "Sri Lanka"},
        {"LR", "Liberia"},
        {"LS", "Lesotho"},
        {"LT", "Lithuania"},
        {"LU", "Luxembourg"},
        {"LV", "Latvia"},
        {"LY", "Libya"},
        {"MA", "Morocco"},
        {"MC", "Monaco"},
        {"MD", "Moldova"},
        {"ME", "Montenegro"},
        {"MF", "Saint Martin"},
        {"MG", "Madagascar"},
        {"MH", "Marshall Islands"},
        {"MK", "North Macedonia"},
        {"ML", "Mali"},
        {"MM", "Myanmar"},
        {"MN", "Mongolia"},
        {"MO", "Macao"},
        {"MP", "Northern Mariana Islands"},
        {"MQ", "Martinique"},
        {"MR", "Mauritania"},
        {"MS", "Montserrat"},
        {"MT", "Malta"},
        {"MU", "Mauritius"},
        {"MV", "Maldives"},
        {"MW", "Malawi"},
        {"MX", "Mexico"},
        {"MY", "Malaysia"},
        {"MZ", "Mozambique"},
        {"NA", "Namibia"},
        {"NC", "New Caledonia"},
        {"NE", "Niger"},
        {"NF", "Norfolk Island"},
        {"NG", "Nigeria"},
        {"NI", "Nicaragua"},
        {"NL", "Netherlands"},
        {"NO", "Norway"},
        {"NP", "Nepal"},
        {"NR", "Nauru"},
        {"NU", "Niue"},
        {"NZ", "New Zealand"},
        {"OM", "Oman"},
        {"PA", "Panama"},
        {"PE", "Peru"},
        {"PF", "French Polynesia"},
        {"PG", "Papua New Guinea"},
        {"PH", "Philippines"},
        {"PK", "Pakistan"},
        {"PL", "Poland"},
        {"PM", "Saint Pierre and Miquelon"},
        {"PN", "Pitcairn"},
        {"PR", "Puerto Rico"},
        {"PS", "Palestine"},
        {"PT", "Portugal"},
        {"PW", "Palau"},
        {"PY", "Paraguay"},
        {"QA", "Qatar"},
        {"RE", "Réunion"},
        {"RO", "Romania"},
        {"RS", "Serbia"},
        {"RU", "Russia"},
        {"RW", "Rwanda"},
        {"SA", "Saudi Arabia"},
        {"SB", "Solomon Islands"},
        {"SC", "Seychelles"},
        {"SD", "Sudan"},
        {"SE", "Sweden"},
        {"SG", "Singapore"},
        {"SH", "Saint Helena"},
        {"SI", "Slovenia"},
        {"SJ", "Svalbard and Jan Mayen"},
        {"SK", "Slovakia"},
        {"SL", "Sierra Leone"},
        {"SM", "San Marino"},
        {"SN", "Senegal"},
        {"SO", "Somalia"},
        {"SR", "Suriname"},
        {"SS", "South Sudan"},
        {"ST", "São Tomé and Príncipe"},
        {"SV", "El Salvador"},
        {"SX", "Sint Maarten"},
        {"SY", "Syria"},
        {"SZ", "Eswatini"},
        {"TC", "Turks and Caicos Islands"},
        {"TD", "Chad"},
        {"TF", "French Southern Territories"},
        {"TG", "Togo"},
        {"TH", "Thailand"},
        {"TJ", "Tajikistan"},
        {"TK", "Tokelau"},
        {"TL", "Timor-Leste"},
        {"TM", "Turkmenistan"},
        {"TN", "Tunisia"},
        {"TO", "Tonga"},
        {"TR", "Turkey"},
        {"TT", "Trinidad and Tobago"},
        {"TV", "Tuvalu"},
        {"TW", "Taiwan"},
        {"TZ", "Tanzania"},
        {"UA", "Ukraine"},
        {"UG", "Uganda"},
        {"UM", "U.S. Minor Outlying Islands"},
        {"US", "United States"},
        {"UY", "Uruguay"},
        {"UZ", "Uzbekistan"},
        {"VA", "Vatican City"},
        {"VC", "Saint Vincent and the Grenadines"},
        {"VE", "Venezuela"},
        {"VG", "British Virgin Islands"},
        {"VI", "U.S. Virgin Islands"},
        {"VN", "Vietnam"},
        {"VU", "Vanuatu"},
        {"WF", "Wallis and Futuna"},
        {"WS", "Samoa"},
        {"YE", "Yemen"},
        {"YT", "Mayotte"},
        {"ZA", "South Africa"},
        {"ZM", "Zambia"},
        {"ZW", "Zimbabwe"}
    };
    return kCountryNames;
}
inline std::string upper(std::string value) {
    for (char& c : value) if (c>='a' && c<='z') c=char(c-'a'+'A');
    return value;
}
inline std::string country_code(const std::string& id, const std::string& label) {
    // Country names from providers take precedence over city identifiers.
    // Precompute the reverse lookup so long location lists remain cheap per frame.
    static const auto names=[] { std::unordered_map<std::string,std::string> result;
        for(const auto& pair:countries()) result.emplace(upper(pair.second),pair.first);
        result.emplace("USA","US"); result.emplace("UNITED STATES OF AMERICA","US");
        result.emplace("UK","GB"); result.emplace("GREAT BRITAIN","GB"); return result; }();
    const auto text=upper(label);
    auto lookup = [&](const std::string& name) -> std::string {
        auto found=names.find(name); if(found!=names.end()) return found->second;
        if(name.size()==2 && countries().count(name)) return name;
        return {};
    };
    if(const auto found=lookup(text); !found.empty()) return found;
    const auto dash=text.find(u8" — ");
    if(dash!=std::string::npos) if(const auto found=lookup(text.substr(0,dash)); !found.empty()) return found;
    const auto dot=text.rfind(u8" · ");
    if(dot!=std::string::npos) if(const auto found=lookup(text.substr(dot+4)); !found.empty()) return found;
    const auto code=upper(id);
    // A two-character location ID is safe only when it is a known ISO code.
    if (code.size()==2 && countries().count(code)) return code;
    return {};
}
inline std::string flag(const std::string& code) {
    if(code.size()!=2 || code[0]<'A' || code[0]>'Z' || code[1]<'A' || code[1]>'Z') return {};
    const unsigned a=unsigned(code[0]-'A'), b=unsigned(code[1]-'A');
    if (!kFcaeFlagPairs[a*26+b]) return {};
    auto utf8=[](unsigned c) {
        std::string s; s += char(0xf0 | (c >> 18)); s += char(0x80 | ((c >> 12)&63));
        s += char(0x80 | ((c >> 6)&63)); s += char(0x80 | (c&63)); return s;
    };
    return utf8(0x1f1e6+a)+utf8(0x1f1e6+b);
}
inline std::string display(const std::string& id, const std::string& label) {
    if (id.empty() || label.empty()) return label;
    // Do not add a second flag to data that already carries one.
    if (label.size()>=4 && (unsigned char)label[0]==0xf0 && (unsigned char)label[1]==0x9f &&
        (unsigned char)label[2]==0x87) return label;
    const auto icon=flag(country_code(id,label));
    return icon.empty() ? label : icon+" "+label;
}
inline std::string psiphon_label(const std::string& code) {
    if(code.empty()) return "Auto";
    const auto normalized=upper(code); auto it=countries().find(normalized);
    return display(normalized,it==countries().end() ? code : std::string(it->second)+" ("+normalized+")");
}
}
