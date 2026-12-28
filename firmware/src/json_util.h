#pragma once
#include <Arduino.h>
#include <cctype>
#include <cstdlib>

namespace JsonUtil {

inline String escape(const char *s) {
    if (!s) return "";
    String out;
    out.reserve(strlen(s) + 16);
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        unsigned char c = *p;
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
                break;
        }
    }
    return out;
}

inline String escape(const String &s) {
    return escape(s.c_str());
}

inline void appendUtf8(String &out, uint32_t cp) {
    if (cp <= 0x7F) {
        out += (char)cp;
    } else if (cp <= 0x7FF) {
        out += (char)(0xC0 | ((cp >> 6) & 0x1F));
        out += (char)(0x80 | (cp & 0x3F));
    } else if (cp <= 0xFFFF) {
        out += (char)(0xE0 | ((cp >> 12) & 0x0F));
        out += (char)(0x80 | ((cp >> 6) & 0x3F));
        out += (char)(0x80 | (cp & 0x3F));
    } else {
        out += (char)(0xF0 | ((cp >> 18) & 0x07));
        out += (char)(0x80 | ((cp >> 12) & 0x3F));
        out += (char)(0x80 | ((cp >> 6) & 0x3F));
        out += (char)(0x80 | (cp & 0x3F));
    }
}

inline int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline int findKeyValueStart(const String &json, const char *key, int fromPos = 0) {
    String pat = "\"";
    pat += key;
    pat += "\"";
    int pos = fromPos;
    const int n = (int)json.length();
    while (pos < n) {
        int idx = json.indexOf(pat, pos);
        if (idx < 0) return -1;
        int j = idx + (int)pat.length();
        while (j < n && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) j++;
        if (j < n && json[j] == ':') {
            j++;
            while (j < n && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) j++;
            return j;
        }
        pos = idx + 1;
    }
    return -1;
}

inline bool extractString(const String &json, const char *key, String &out, int fromPos = 0) {
    int j = findKeyValueStart(json, key, fromPos);
    if (j < 0 || j >= (int)json.length() || json[j] != '"') return false;
    j++;
    String res;
    const int n = (int)json.length();
    while (j < n) {
        char c = json[j++];
        if (c == '"') {
            out = res;
            return true;
        }
        if (c == '\\' && j < n) {
            char e = json[j++];
            switch (e) {
                case '"':  res += '"'; break;
                case '\\': res += '\\'; break;
                case '/':  res += '/'; break;
                case 'b':  res += '\b'; break;
                case 'f':  res += '\f'; break;
                case 'n':  res += '\n'; break;
                case 'r':  res += '\r'; break;
                case 't':  res += '\t'; break;
                case 'u':
                    if (j + 4 <= n) {
                        int h0 = hexVal(json[j]), h1 = hexVal(json[j + 1]),
                            h2 = hexVal(json[j + 2]), h3 = hexVal(json[j + 3]);
                        if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                            uint32_t cp = (uint32_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                            appendUtf8(res, cp);
                            j += 4;
                        }
                    }
                    break;
                default:
                    res += e;
                    break;
            }
        } else {
            res += c;
        }
    }
    return false;
}

inline bool extractInt(const String &json, const char *key, int &out, int fromPos = 0) {
    int j = findKeyValueStart(json, key, fromPos);
    if (j < 0 || j >= (int)json.length()) return false;
    if (json[j] == '"') j++;
    char buf[24];
    int k = 0;
    if (j < (int)json.length() && (json[j] == '-' || json[j] == '+')) {
        buf[k++] = json[j++];
    }
    while (j < (int)json.length() && isdigit((unsigned char)json[j]) && k < (int)sizeof(buf) - 1) {
        buf[k++] = json[j++];
    }
    if (k == 0 || (k == 1 && (buf[0] == '-' || buf[0] == '+'))) return false;
    buf[k] = '\0';
    out = atoi(buf);
    return true;
}

inline bool extractBool(const String &json, const char *key, bool &out, int fromPos = 0) {
    int j = findKeyValueStart(json, key, fromPos);
    if (j < 0) return false;
    if (json.startsWith("true", j) || json.startsWith("1", j)) {
        out = true;
        return true;
    }
    if (json.startsWith("false", j) || json.startsWith("0", j)) {
        out = false;
        return true;
    }
    return false;
}

inline String urlEncode(const String &s) {
    String out;
    out.reserve(s.length() * 2);
    const char *hex = "0123456789ABCDEF";
    for (size_t i = 0; i < s.length(); ++i) {
        unsigned char c = (unsigned char)s[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out += (char)c;
        } else {
            out += '%';
            out += hex[(c >> 4) & 0x0F];
            out += hex[c & 0x0F];
        }
    }
    return out;
}

} // namespace JsonUtil
