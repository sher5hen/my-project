// =============================================================================
//  ИАС БИ «Argus» — высокопроизводительный парсер Nmap XML
// -----------------------------------------------------------------------------
//  Язык: C++17, внешних зависимостей нет (собственный мини-парсер XML).
//
//  Назначение: преобразование XML-вывода Nmap (-oX) во внутренний JSON-формат
//  системы. Данный формат совпадает с выходом резервного парсера на Python
//  (core/parsers.py, NmapXMLParser), что позволяет прозрачно заменять один
//  компонент другим.
//
//  Сборка:  g++ -O2 -std=c++17 -Wall -Wextra -o nmap_xml_parser nmap_xml_parser.cpp
//  Запуск:  ./nmap_xml_parser <nmap_output.xml> [output.json]
//           (без второго аргумента результат печатается в stdout)
//
//  Коды возврата: 0 — успех, 1 — ошибка аргументов, 2 — ошибка разбора.
// =============================================================================

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// -----------------------------------------------------------------------------
// Декодирование XML-сущностей (&amp; &lt; &gt; &quot; &apos; &#NN; &#xNN;)
// -----------------------------------------------------------------------------
static void appendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

static std::string decodeEntities(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        if (s[i] != '&') { out += s[i++]; continue; }
        size_t semi = s.find(';', i);
        if (semi == std::string::npos || semi - i > 12) { out += s[i++]; continue; }
        std::string ent = s.substr(i + 1, semi - i - 1);
        if (ent == "amp")       out += '&';
        else if (ent == "lt")   out += '<';
        else if (ent == "gt")   out += '>';
        else if (ent == "quot") out += '"';
        else if (ent == "apos") out += '\'';
        else if (!ent.empty() && ent[0] == '#') {
            uint32_t cp = 0;
            bool ok = false;
            if (ent.size() > 1 && (ent[1] == 'x' || ent[1] == 'X')) {
                cp = static_cast<uint32_t>(std::strtoul(ent.c_str() + 2, nullptr, 16));
                ok = ent.size() > 2;
            } else {
                cp = static_cast<uint32_t>(std::strtoul(ent.c_str() + 1, nullptr, 10));
                ok = ent.size() > 1;
            }
            if (ok && cp > 0) appendUtf8(out, cp); else out += '?';
        } else {
            out += '?';  // неизвестная сущность
        }
        i = semi + 1;
    }
    return out;
}

// -----------------------------------------------------------------------------
// Минимальный DOM-парсер XML (без внешних библиотек)
// -----------------------------------------------------------------------------
struct XmlAttr {
    std::string name;
    std::string value;
};

struct XmlNode {
    std::string name;
    std::vector<XmlAttr> attrs;
    std::vector<XmlNode*> children;
    std::string text;  // конкатенация текстовых узлов (без пробелов по краям)

    ~XmlNode() {
        for (XmlNode* c : children) delete c;
    }

    const std::string* attr(const std::string& key) const {
        for (const XmlAttr& a : attrs)
            if (a.name == key) return &a.value;
        return nullptr;
    }

    const XmlNode* child(const std::string& key) const {
        for (const XmlNode* c : children)
            if (c->name == key) return c;
        return nullptr;
    }

    std::vector<const XmlNode*> childrenNamed(const std::string& key) const {
        std::vector<const XmlNode*> result;
        for (const XmlNode* c : children)
            if (c->name == key) result.push_back(c);
        return result;
    }
};

class XmlParser {
public:
    explicit XmlParser(const std::string& source) : src_(source) {}

    XmlNode* parseDocument() {
        XmlNode* root = nullptr;
        while (true) {
            skipWhitespace();
            if (pos_ >= src_.size()) break;
            if (peek() != '<')
                throw std::runtime_error(errPos() + "ожидался '<'");
            if (startsWith("<?")) {
                skipUntil("?>");
            } else if (startsWith("<!--")) {
                skipUntil("-->");
            } else if (startsWith("<!")) {
                skipUntil(">");  // DOCTYPE и прочие декларации
            } else {
                XmlNode* node = parseElement();
                if (node) {
                    if (!root) root = node;
                    // дополнительные корневые элементы игнорируем
                }
            }
        }
        if (!root) throw std::runtime_error("XML не содержит корневого элемента");
        return root;
    }

private:
    const std::string& src_;
    size_t pos_ = 0;

    char peek() const { return src_[pos_]; }

    bool startsWith(const char* prefix) const {
        size_t n = std::string(prefix).size();
        return src_.compare(pos_, n, prefix) == 0;
    }

    std::string errPos() const {
        size_t line = 1, col = 1;
        for (size_t i = 0; i < pos_ && i < src_.size(); ++i) {
            if (src_[i] == '\n') { ++line; col = 1; } else ++col;
        }
        return "строка " + std::to_string(line) + ", столбец " +
               std::to_string(col) + ": ";
    }

    void skipWhitespace() {
        while (pos_ < src_.size() &&
               (src_[pos_] == ' ' || src_[pos_] == '\t' || src_[pos_] == '\n' ||
                src_[pos_] == '\r'))
            ++pos_;
    }

    void skipUntil(const char* terminator) {
        size_t found = src_.find(terminator, pos_);
        if (found == std::string::npos)
            throw std::runtime_error(errPos() + "незакрытая конструкция");
        pos_ = found + std::string(terminator).size();
    }

    std::string readName() {
        size_t start = pos_;
        while (pos_ < src_.size() &&
               (std::isalnum(static_cast<unsigned char>(src_[pos_])) ||
                src_[pos_] == '_' || src_[pos_] == '-' || src_[pos_] == ':' ||
                src_[pos_] == '.'))
            ++pos_;
        if (start == pos_)
            throw std::runtime_error(errPos() + "ожидалось имя элемента");
        return src_.substr(start, pos_ - start);
    }

    XmlNode* parseElement() {
        ++pos_;  // пропускаем '<'
        if (pos_ < src_.size() && src_[pos_] == '/')
            throw std::runtime_error(errPos() + "неожиданный закрывающий тег");
        XmlNode* node = new XmlNode();
        node->name = readName();

        // Атрибуты
        while (true) {
            skipWhitespace();
            if (pos_ >= src_.size())
                throw std::runtime_error(errPos() + "обрыв документа в теге <" + node->name + ">");
            if (peek() == '>') { ++pos_; break; }
            if (startsWith("/>")) { pos_ += 2; return node; }  // самозакрытый
            if (peek() == '/') { ++pos_; continue; }
            XmlAttr attr;
            attr.name = readName();
            skipWhitespace();
            if (pos_ >= src_.size() || peek() != '=')
                throw std::runtime_error(errPos() + "у атрибута '" + attr.name + "' нет значения");
            ++pos_;  // '='
            skipWhitespace();
            char quote = peek();
            if (quote != '"' && quote != '\'')
                throw std::runtime_error(errPos() + "значение атрибута должно быть в кавычках");
            ++pos_;
            size_t start = pos_;
            while (pos_ < src_.size() && src_[pos_] != quote) ++pos_;
            if (pos_ >= src_.size())
                throw std::runtime_error(errPos() + "незакрытое значение атрибута");
            attr.value = decodeEntities(src_.substr(start, pos_ - start));
            ++pos_;  // закрывающая кавычка
            node->attrs.push_back(std::move(attr));
        }

        // Дочерние узлы до </name>
        std::string textBuf;
        while (true) {
            if (pos_ >= src_.size())
                throw std::runtime_error(errPos() + "нет закрывающего тега для <" + node->name + ">");
            if (startsWith("<!--")) { skipUntil("-->"); continue; }
            if (startsWith("<![CDATA[")) {
                pos_ += 9;
                size_t end = src_.find("]]>", pos_);
                if (end == std::string::npos)
                    throw std::runtime_error(errPos() + "незакрытый CDATA");
                textBuf += src_.substr(pos_, end - pos_);
                pos_ = end + 3;
                continue;
            }
            if (startsWith("<?")) { skipUntil("?>"); continue; }
            if (startsWith("</")) {
                pos_ += 2;
                std::string closeName = readName();
                skipWhitespace();
                if (pos_ >= src_.size() || peek() != '>')
                    throw std::runtime_error(errPos() + "некорректный закрывающий тег");
                ++pos_;
                if (closeName != node->name)
                    throw std::runtime_error(errPos() + "ожидался </" + node->name +
                                             ">, найден </" + closeName + ">");
                break;
            }
            if (peek() == '<') {
                XmlNode* child = parseElement();
                if (!textBuf.empty()) { node->text += textBuf; textBuf.clear(); }
                node->children.push_back(child);
            } else {
                size_t start = pos_;
                while (pos_ < src_.size() && peek() != '<') ++pos_;
                textBuf += src_.substr(start, pos_ - start);
            }
        }
        if (!textBuf.empty()) node->text += textBuf;

        // нормализация: убираем ведущие/хвостовые пробелы
        node->text = trim(node->text);
        return node;
    }

    static std::string trim(const std::string& s) {
        size_t b = s.find_first_not_of(" \t\r\n");
        if (b == std::string::npos) return "";
        size_t e = s.find_last_not_of(" \t\r\n");
        return s.substr(b, e - b + 1);
    }
};

// -----------------------------------------------------------------------------
// Экстракция данных Nmap из XML-дерева
// -----------------------------------------------------------------------------
struct ScriptInfo {
    std::string id;
    std::string output;
};

struct PortInfo {
    int portid = 0;
    std::string protocol;
    std::string state;
    std::string service;    // service/@name
    std::string product;    // service/@product
    std::string version;    // service/@version
    std::string extrainfo;  // service/@extrainfo
    std::string tunnel;     // service/@tunnel
    std::vector<ScriptInfo> scripts;
};

struct HostInfo {
    std::string address;
    std::string hostname;
    std::vector<PortInfo> ports;
};

static std::vector<HostInfo> extractHosts(const XmlNode* root) {
    std::vector<HostInfo> hosts;
    for (const XmlNode* host : root->childrenNamed("host")) {
        const std::string* status = host->child("status")
                                        ? host->child("status")->attr("state")
                                        : nullptr;
        if (status && *status != "up") continue;  // пропускаем недоступные узлы

        HostInfo info;
        // Предпочитаем IPv4/IPv6-адрес, MAC — как запасной вариант
        for (const XmlNode* addr : host->childrenNamed("address")) {
            const std::string* type = addr->attr("addrtype");
            const std::string* value = addr->attr("addr");
            if (!value) continue;
            std::string t = type ? *type : "";
            if (t == "ipv4" || t == "ipv6") {
                if (info.address.empty() || t == "ipv4") info.address = *value;
            } else if (info.address.empty() && t == "mac") {
                info.address = *value;
            }
        }

        if (const XmlNode* hostnames = host->child("hostnames")) {
            if (const XmlNode* hn = hostnames->child("hostname")) {
                if (const std::string* name = hn->attr("name"))
                    info.hostname = *name;
            }
        }

        if (const XmlNode* ports = host->child("ports")) {
            for (const XmlNode* portNode : ports->childrenNamed("port")) {
                PortInfo port;
                const std::string* portid = portNode->attr("portid");
                const std::string* proto = portNode->attr("protocol");
                if (portid) port.portid = std::atoi(portid->c_str());
                port.protocol = proto ? *proto : "tcp";

                if (const XmlNode* st = portNode->child("state")) {
                    if (const std::string* sv = st->attr("state"))
                        port.state = *sv;
                }
                if (const XmlNode* svc = portNode->child("service")) {
                    if (const std::string* v = svc->attr("name")) port.service = *v;
                    if (const std::string* v = svc->attr("product")) port.product = *v;
                    if (const std::string* v = svc->attr("version")) port.version = *v;
                    if (const std::string* v = svc->attr("extrainfo")) port.extrainfo = *v;
                    if (const std::string* v = svc->attr("tunnel")) port.tunnel = *v;
                }
                for (const XmlNode* sc : portNode->childrenNamed("script")) {
                    ScriptInfo si;
                    if (const std::string* v = sc->attr("id")) si.id = *v;
                    if (const std::string* v = sc->attr("output"))
                        si.output = *v;
                    else
                        si.output = sc->text;
                    port.scripts.push_back(std::move(si));
                }
                info.ports.push_back(std::move(port));
            }
        }
        hosts.push_back(std::move(info));
    }
    return hosts;
}

// -----------------------------------------------------------------------------
// Сериализация в JSON
// -----------------------------------------------------------------------------
static std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);  // UTF-8 пропускаем как есть
                }
        }
    }
    return out;
}

static std::string q(const std::string& s) { return "\"" + jsonEscape(s) + "\""; }

static std::string serialize(const std::vector<HostInfo>& hosts) {
    std::ostringstream out;
    out << "{\n";
    out << "  \"scanner\": \"nmap\",\n";
    out << "  \"parser\": \"cpp\",\n";
    out << "  \"hosts\": [";
    bool firstHost = true;
    for (const HostInfo& h : hosts) {
        if (!firstHost) out << ",";
        firstHost = false;
        out << "\n    {\n";
        out << "      \"address\": " << q(h.address) << ",\n";
        out << "      \"hostname\": " << q(h.hostname) << ",\n";
        out << "      \"ports\": [";
        bool firstPort = true;
        for (const PortInfo& p : h.ports) {
            if (!firstPort) out << ",";
            firstPort = false;
            out << "\n        {\n";
            out << "          \"port\": " << p.portid << ",\n";
            out << "          \"protocol\": " << q(p.protocol) << ",\n";
            out << "          \"state\": " << q(p.state) << ",\n";
            out << "          \"service\": " << q(p.service) << ",\n";
            out << "          \"product\": " << q(p.product) << ",\n";
            out << "          \"version\": " << q(p.version) << ",\n";
            out << "          \"extrainfo\": " << q(p.extrainfo) << ",\n";
            out << "          \"tunnel\": " << q(p.tunnel) << ",\n";
            out << "          \"scripts\": [";
            bool firstScript = true;
            for (const ScriptInfo& s : p.scripts) {
                if (!firstScript) out << ",";
                firstScript = false;
                out << "\n            {\"id\": " << q(s.id)
                    << ", \"output\": " << q(s.output) << "}";
            }
            out << (p.scripts.empty() ? "" : "\n          ") << "]\n";
            out << "        }";
        }
        out << (h.ports.empty() ? "" : "\n      ") << "]\n";
        out << "    }";
    }
    out << (hosts.empty() ? "" : "\n  ") << "]\n";
    out << "}\n";
    return out.str();
}

// -----------------------------------------------------------------------------
// Точка входа
// -----------------------------------------------------------------------------
int main(int argc, char* argv[]) {
    if (argc < 2 || argc > 3) {
        std::cerr << "Использование: " << argv[0]
                  << " <nmap_output.xml> [output.json]\n";
        return 1;
    }

    std::ifstream in(argv[1], std::ios::binary);
    if (!in) {
        std::cerr << "Ошибка: не удалось открыть файл " << argv[1] << "\n";
        return 2;
    }
    std::stringstream buffer;
    buffer << in.rdbuf();
    std::string source = buffer.str();

    try {
        XmlParser parser(source);
        XmlNode* root = parser.parseDocument();
        std::vector<HostInfo> hosts = extractHosts(root);
        std::string json = serialize(hosts);
        delete root;

        if (argc == 3) {
            std::ofstream out(argv[2], std::ios::binary);
            if (!out) {
                std::cerr << "Ошибка: не удалось записать " << argv[2] << "\n";
                return 2;
            }
            out << json;
        } else {
            std::cout << json;
        }
    } catch (const std::exception& e) {
        std::cerr << "Ошибка разбора " << argv[1] << ": " << e.what() << "\n";
        return 2;
    }
    return 0;
}
