#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <memory>
#include <mutex>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <climits>
#include <condition_variable>
#include <thread>
#include <atomic>
#include <chrono>
#include <csignal>
#include <random>
#include <iomanip>
#include <map>
#include <set>
#include <deque>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <utility>
#include <sstream>


// -------------------------------------------------------------
// Couche de compatibilité réseau/processus multiplateforme.
// Sous Windows, on s'appuie sur Winsock2 (sockets) et l'API Win32
// (CreateProcess) à la place des en-têtes POSIX (sockets BSD, fork/exec).
// -------------------------------------------------------------
#ifdef _WIN32
    #define WIN32_LEAN_AND_MEAN
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <windows.h>
    #pragma comment(lib, "ws2_32.lib")
    using socket_t = SOCKET;
    static const socket_t INVALID_SOCK = INVALID_SOCKET;
    inline void closeSocket(socket_t s) { closesocket(s); }
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <sys/wait.h>
    #include <sys/stat.h>
    using socket_t = int;
    static const socket_t INVALID_SOCK = -1;
    inline void closeSocket(socket_t s) { close(s); }
#endif

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include "httplib.h"

// Tous les fichiers de données vivent dans le sous-dossier "data/", qui
// correspond au point de montage du volume Docker persistant (/app/data).
// Ne JAMAIS les remettre à la racine : ce dossier n'est pas sauvegardé par
// le volume et son contenu serait perdu à chaque recréation du conteneur.
const std::string DATA_DIR = "data";
const std::string SITES_FILE = DATA_DIR + "/data_sites.json";
const std::string MACHINES_FILE = DATA_DIR + "/data_machines.json";
const std::string LINKS_FILE = DATA_DIR + "/data_links.json";
const std::string SETTINGS_FILE = DATA_DIR + "/data_settings.json";
// Journal des erreurs de ping (une entrée par échec individuel, même mineur,
// avant que le seuil de bascule en rouge ne soit atteint), ainsi que des
// rétablissements. Chiffré et sauvegardé comme les autres fichiers de données.
const std::string LOGS_FILE = DATA_DIR + "/data_logs.json";
// Fichier contenant la clé symétrique (générée aléatoirement au premier lancement)
// utilisée pour chiffrer/déchiffrer tous les fichiers de données ci-dessus.
const std::string KEY_FILE = DATA_DIR + "/data.key";
// Fichier contenant les identifiants du compte admin (utilisateur, sel et hash
// du mot de passe, indicateur "changement obligatoire"), chiffré comme le reste.
const std::string AUTH_FILE = DATA_DIR + "/data_auth.json";

// -------------------------------------------------------------
// Compte admin — identifiants par défaut au tout premier démarrage
// -------------------------------------------------------------
// Plus aucun mot de passe par défaut connu n'est embarqué dans le programme :
// au tout premier démarrage, un mot de passe ALÉATOIRE est généré et affiché
// une seule fois dans les logs (docker compose logs checker). Il peut aussi
// être imposé via la variable CHECKER_ADMIN_PASSWORD. Dans les deux cas,
// l'application oblige à le changer dès la première connexion (et refuse
// toute autre requête API tant que ce n'est pas fait, côté serveur).
const std::string DEFAULT_ADMIN_USER = "admin";
// Ancien mot de passe par défaut des versions précédentes : uniquement utilisé
// pour détecter une installation existante qui l'utiliserait encore.
const std::string LEGACY_DEFAULT_ADMIN_PASS = "admin123";
const size_t MIN_PASSWORD_LEN = 8;

enum class Status { INCONNU, CONNECTE, DECONNECTE };

std::string statusToString(Status s) {
    switch (s) {
        case Status::CONNECTE:   return "CONNECTE";
        case Status::DECONNECTE: return "DECONNECTE";
        default:                 return "INCONNU";
    }
}

std::string nowString() {
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t); // ordre d'arguments inversé par rapport à localtime_r POSIX
#else
    localtime_r(&t, &tm);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

std::string jsonEscape(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    oss << buf;
                } else {
                    oss << static_cast<char>(c);
                }
        }
    }
    return oss.str();
}

static void appendUtf8(std::string& out, unsigned int cp) {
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

static bool parseHex4(const std::string& s, size_t pos, unsigned int& out) {
    if (pos + 4 > s.size()) return false;
    unsigned int v = 0;
    for (size_t i = 0; i < 4; ++i) {
        char c = s[pos + i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
        else return false;
    }
    out = v;
    return true;
}

// Lit un champ texte d'un objet JSON en décodant correctement les séquences
// d'échappement (\" \\ \n \uXXXX ...). L'ancienne version s'arrêtait au premier
// guillemet, même échappé : un nom ou un mot de passe contenant un " était
// tronqué silencieusement (un mot de passe "Abc\"defghij" devenait "Abc\").
// Si la valeur n'est pas une chaîne JSON (null, nombre...), renvoie "".
std::string getJsonStringField(const std::string& body, const std::string& key) {
    auto pos = body.find("\"" + key + "\"");
    if (pos == std::string::npos) return "";
    pos = body.find(':', pos);
    if (pos == std::string::npos) return "";
    ++pos;
    while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos]))) ++pos;
    if (pos >= body.size() || body[pos] != '"') return "";

    std::string out;
    for (size_t i = pos + 1; i < body.size(); ++i) {
        char c = body[i];
        if (c == '"') return out;
        if (c != '\\') { out += c; continue; }
        if (++i >= body.size()) return "";
        switch (body[i]) {
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'u': {
                unsigned int cp = 0;
                if (!parseHex4(body, i + 1, cp)) return "";
                i += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 < body.size() &&
                    body[i + 1] == '\\' && body[i + 2] == 'u') {
                    unsigned int low = 0;
                    if (parseHex4(body, i + 3, low) && low >= 0xDC00 && low <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        i += 6;
                    }
                }
                appendUtf8(out, cp);
                break;
            }
            default: out += body[i]; // \" \\ \/
        }
    }
    return ""; // chaîne non terminée
}

// Ancien comportement (arrêt au premier guillemet, sans décodage). Conservé
// UNIQUEMENT pour reconnaître les mots de passe enregistrés par les versions
// précédentes, qui étaient hachés sous cette forme tronquée/non décodée : à la
// première connexion réussie, le hash est automatiquement recalculé.
std::string getJsonStringFieldLegacy(const std::string& body, const std::string& key) {
    auto pos = body.find("\"" + key + "\"");
    if (pos == std::string::npos) return "";
    pos = body.find(':', pos);
    if (pos == std::string::npos) return "";
    auto start = body.find('"', pos);
    if (start == std::string::npos) return "";
    auto end = body.find('"', start + 1);
    if (end == std::string::npos) return "";
    return body.substr(start + 1, end - start - 1);
}

// Supprime les caractères de contrôle (retours à la ligne, NUL...) et limite
// la longueur en octets sans couper un caractère UTF-8 en deux.
std::string sanitizeText(const std::string& in, size_t maxBytes) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (c < 0x20 || c == 0x7f) continue;
        out += static_cast<char>(c);
    }
    if (out.size() > maxBytes) {
        size_t cut = maxBytes;
        while (cut > 0 && (static_cast<unsigned char>(out[cut]) & 0xC0) == 0x80) --cut;
        out.resize(cut);
    }
    return out;
}

// Nom d'hôte ou adresse IP (v4/v6) : uniquement lettres, chiffres, '.', '-',
// '_' et ':'. Ne peut pas commencer par '-' (sinon "ping" l'interpréterait
// comme une option) et ne contient jamais d'espace, de guillemet ou de
// caractère spécial interprétable par un shell ou un en-tête SMTP.
bool isValidHostOrIp(const std::string& h) {
    if (h.empty() || h.size() > 253) return false;
    if (h[0] == '-' || h[0] == '.') return false;
    for (unsigned char c : h) {
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == '_' || c == ':')) return false;
    }
    return true;
}

// Adresse e-mail "sûre" : aucun caractère de contrôle, espace, chevron ou
// virgule (qui permettraient d'injecter des commandes SMTP ou des en-têtes).
bool isSafeEmailAddress(const std::string& a) {
    if (a.size() < 3 || a.size() > 254) return false;
    size_t at = a.find('@');
    if (at == std::string::npos || at == 0 || at == a.size() - 1) return false;
    if (a.find('@', at + 1) != std::string::npos) return false;
    for (unsigned char c : a) {
        if (c <= 0x20 || c >= 0x7f) return false;
        if (c == '<' || c == '>' || c == ',' || c == ';' || c == '"' || c == '\\') return false;
    }
    return true;
}

std::string htmlEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        switch (c) {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default:   out += c;
        }
    }
    return out;
}

std::string asciiLower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string normalizeSize(const std::string& size) {
    if (size == "small" || size == "medium" || size == "large") return size;
    return "";
}

// Refuse les mots de passe triviaux (liste courte, volontairement simple).
bool isWeakPassword(const std::string& pass, const std::string& username) {
    std::string l = asciiLower(pass);
    static const char* common[] = {
        "admin123", "administrateur", "password", "password1", "password123", "motdepasse",
        "12345678", "123456789", "1234567890", "azertyui", "azerty123", "azertyuiop",
        "qwertyui", "qwerty123", "admin1234", "checker123", "changeme", "supervision"
    };
    for (const char* c : common) if (l == c) return true;
    if (l == asciiLower(username)) return true;
    bool allSame = true;
    for (char c : pass) if (c != pass[0]) { allSame = false; break; }
    return allSame;
}

double getJsonNumberField(const std::string& body, const std::string& key, double defaultVal = 0) {
    auto pos = body.find("\"" + key + "\"");
    if (pos == std::string::npos) return defaultVal;
    pos = body.find(':', pos);
    if (pos == std::string::npos) return defaultVal;
    std::string valStr;
    for (size_t i = pos + 1; i < body.length(); ++i) {
        char c = body[i];
        if (std::isdigit(c) || c == '.' || c == '-') valStr += c;
        else if (!valStr.empty() && !std::isspace(c)) break;
    }
    try { return valStr.empty() ? defaultVal : std::stod(valStr); } catch (...) { return defaultVal; }
}

bool getJsonBoolField(const std::string& body, const std::string& key, bool defaultVal = false) {
    auto pos = body.find("\"" + key + "\"");
    if (pos == std::string::npos) return defaultVal;
    auto truePos = body.find("true", pos);
    auto falsePos = body.find("false", pos);
    if (truePos != std::string::npos && (falsePos == std::string::npos || truePos < falsePos)) return true;
    if (falsePos != std::string::npos) return false;
    return defaultVal;
}

// Découpe un tableau JSON de type [{...},{...}] en sous-chaînes "{...}" individuelles,
// en ignorant les accolades qui apparaissent à l'intérieur de chaînes de caractères.
std::vector<std::string> splitJsonObjects(const std::string& json) {
    std::vector<std::string> result;
    int depth = 0;
    bool inStr = false;
    bool esc = false;
    size_t start = std::string::npos;
    for (size_t i = 0; i < json.size(); ++i) {
        char c = json[i];
        if (inStr) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') inStr = false;
            continue;
        }
        if (c == '"') { inStr = true; continue; }
        if (c == '{') {
            if (depth == 0) start = i;
            depth++;
        } else if (c == '}') {
            depth--;
            if (depth == 0 && start != std::string::npos) {
                result.push_back(json.substr(start, i - start + 1));
                start = std::string::npos;
            }
        }
    }
    return result;
}

std::string readFileContents(const std::string& path) {
    std::ifstream in(path);
    if (!in) return "";
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// -------------------------------------------------------------
// Chiffrement au repos (AES-256-GCM) des fichiers de données
// -------------------------------------------------------------
// Toutes les données persistées sur disque (sites, équipements, liens,
// paramètres SMTP) sont chiffrées avec AES-256-GCM. La clé de 32 octets
// est générée aléatoirement au tout premier démarrage et sauvegardée dans
// KEY_FILE avec des permissions restreintes (lecture/écriture propriétaire
// uniquement). Format du fichier chiffré sur disque :
//   [ 12 octets IV ][ 16 octets TAG GCM ][ ciphertext ]
static const size_t AES_KEY_LEN = 32; // AES-256
static const size_t GCM_IV_LEN = 12;
static const size_t GCM_TAG_LEN = 16;

std::vector<unsigned char> g_dataKey;

std::vector<unsigned char> readBinaryFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void writeBinaryFile(const std::string& path, const std::vector<unsigned char>& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (out) out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

// --- Clé fournie hors du volume de données (recommandé) -------------------
// Par défaut la clé vit dans data/data.key, à côté des données chiffrées : si
// le volume est copié ou fuite, clé et données partent ensemble. Pour séparer
// les deux, fournir la clé (64 caractères hexadécimaux) via :
//   CHECKER_DATA_KEY       = la clé elle-même (variable d'environnement)
//   CHECKER_DATA_KEY_FILE  = chemin d'un fichier la contenant (ex: secret Docker
//                            /run/secrets/checker_key), en hexa ou en 32 octets bruts
std::vector<unsigned char> fromHex(const std::string& hex);

static bool isHexOfLength(const std::string& s, size_t len) {
    if (s.size() != len) return false;
    for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    return true;
}

static std::string trimWhitespace(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

static std::vector<unsigned char> loadExternalDataKey() {
    const char* keyFileEnv = std::getenv("CHECKER_DATA_KEY_FILE");
    const char* keyEnv = std::getenv("CHECKER_DATA_KEY");
    std::vector<unsigned char> key;

    if (keyFileEnv && *keyFileEnv) {
        auto raw = readBinaryFile(keyFileEnv);
        if (raw.size() == AES_KEY_LEN) {
            key = raw;
        } else {
            std::string txt = trimWhitespace(std::string(raw.begin(), raw.end()));
            if (isHexOfLength(txt, AES_KEY_LEN * 2)) key = fromHex(txt);
        }
        if (key.size() != AES_KEY_LEN) {
            std::cerr << "ERREUR: CHECKER_DATA_KEY_FILE (" << keyFileEnv << ") est illisible ou ne contient pas "
                         "une clé valide (64 caractères hexadécimaux ou 32 octets).\n";
            std::exit(1);
        }
    } else if (keyEnv && *keyEnv) {
        std::string txt = trimWhitespace(keyEnv);
        if (!isHexOfLength(txt, AES_KEY_LEN * 2)) {
            std::cerr << "ERREUR: CHECKER_DATA_KEY doit contenir exactement 64 caractères hexadécimaux "
                         "(générer avec : openssl rand -hex 32).\n";
            std::exit(1);
        }
        key = fromHex(txt);
    } else {
        return {};
    }

    // Migration depuis une installation existante : si data/data.key existe, la
    // clé fournie doit être IDENTIQUE, sinon les données existantes deviendraient
    // illisibles (et seraient écrasées par des données de démonstration).
    auto legacy = readBinaryFile(KEY_FILE);
    if (legacy.size() == AES_KEY_LEN) {
        if (legacy == key) {
            std::cout << "ATTENTION: " << KEY_FILE << " est encore présent à côté des données alors qu'une clé "
                         "externe est configurée. Supprimez-le pour que la clé ne soit plus stockée avec les données.\n";
        } else {
            std::cerr << "ERREUR: " << KEY_FILE << " existe et diffère de la clé externe fournie. Démarrer ainsi "
                         "rendrait les données existantes illisibles.\n"
                         "  -> Pour migrer : mettez dans CHECKER_DATA_KEY la valeur hexadécimale actuelle de data.key "
                         "(ex: od -An -tx1 -v data/data.key | tr -d ' \\n'), redémarrez, puis supprimez data.key.\n"
                         "  -> Nouvelle installation sans données à conserver : supprimez data.key.\n";
            std::exit(1);
        }
    }
    return key;
}

// Charge la clé de chiffrement depuis KEY_FILE, ou en génère une nouvelle
// (cryptographiquement aléatoire) si le fichier n'existe pas encore.
std::vector<unsigned char> loadOrCreateDataKey() {
    {
        std::vector<unsigned char> external = loadExternalDataKey();
        if (!external.empty()) return external;
    }
    auto existing = readBinaryFile(KEY_FILE);
    if (existing.size() == AES_KEY_LEN) return existing;

    std::vector<unsigned char> key(AES_KEY_LEN);
    if (RAND_bytes(key.data(), static_cast<int>(AES_KEY_LEN)) != 1) {
        std::cerr << "ERREUR: impossible de générer une clé de chiffrement aléatoire.\n";
        std::exit(1);
    }
    writeBinaryFile(KEY_FILE, key);
    // Restreint l'accès au fichier de clé au seul propriétaire du processus.
#ifndef _WIN32
    chmod(KEY_FILE.c_str(), S_IRUSR | S_IWUSR);
#endif
    std::cout << "Nouvelle clé de chiffrement générée (" << KEY_FILE << ").\n";
    return key;
}

// Chiffre `plaintext` avec AES-256-GCM et renvoie [IV][TAG][ciphertext].
std::vector<unsigned char> encryptBytes(const std::string& plaintext, const std::vector<unsigned char>& key) {
    std::vector<unsigned char> iv(GCM_IV_LEN);
    RAND_bytes(iv.data(), static_cast<int>(GCM_IV_LEN));

    std::vector<unsigned char> ciphertext(plaintext.size());
    unsigned char tag[GCM_TAG_LEN];
    int outLen = 0, totalLen = 0;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(GCM_IV_LEN), nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());

    EVP_EncryptUpdate(ctx, ciphertext.data(), &outLen,
                       reinterpret_cast<const unsigned char*>(plaintext.data()),
                       static_cast<int>(plaintext.size()));
    totalLen = outLen;
    EVP_EncryptFinal_ex(ctx, ciphertext.data() + totalLen, &outLen);
    totalLen += outLen;
    ciphertext.resize(totalLen);

    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(GCM_TAG_LEN), tag);
    EVP_CIPHER_CTX_free(ctx);

    std::vector<unsigned char> out;
    out.reserve(GCM_IV_LEN + GCM_TAG_LEN + ciphertext.size());
    out.insert(out.end(), iv.begin(), iv.end());
    out.insert(out.end(), tag, tag + GCM_TAG_LEN);
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    return out;
}

// Déchiffre un blob produit par encryptBytes(). Renvoie {true, plaintext} en cas
// de succès (intégrité vérifiée par le tag GCM), ou {false, ""} sinon.
std::pair<bool, std::string> decryptBytes(const std::vector<unsigned char>& blob, const std::vector<unsigned char>& key) {
    if (blob.size() < GCM_IV_LEN + GCM_TAG_LEN) return { false, "" };

    const unsigned char* iv = blob.data();
    const unsigned char* tag = blob.data() + GCM_IV_LEN;
    const unsigned char* cipher = blob.data() + GCM_IV_LEN + GCM_TAG_LEN;
    size_t cipherLen = blob.size() - GCM_IV_LEN - GCM_TAG_LEN;

    std::vector<unsigned char> plaintext(cipherLen);
    int outLen = 0, totalLen = 0;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(GCM_IV_LEN), nullptr);
    EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv);

    EVP_DecryptUpdate(ctx, plaintext.data(), &outLen, cipher, static_cast<int>(cipherLen));
    totalLen = outLen;

    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(GCM_TAG_LEN), const_cast<unsigned char*>(tag));
    int ret = EVP_DecryptFinal_ex(ctx, plaintext.data() + totalLen, &outLen);
    EVP_CIPHER_CTX_free(ctx);

    if (ret <= 0) return { false, "" }; // tag invalide : fichier corrompu ou mauvaise clé
    totalLen += outLen;
    plaintext.resize(totalLen);
    return { true, std::string(plaintext.begin(), plaintext.end()) };
}

// Chiffre `content` et l'écrit dans `path`.
void writeEncryptedFile(const std::string& path, const std::string& content) {
    writeBinaryFile(path, encryptBytes(content, g_dataKey));
}

// Lit et déchiffre `path`. Par compatibilité, si le fichier existant n'est pas
// un blob chiffré valide mais ressemble à du JSON en clair (anciennes données
// d'avant la mise en place du chiffrement), il est chargé tel quel : il sera
// automatiquement re-chiffré à la prochaine sauvegarde.
std::string readEncryptedFile(const std::string& path) {
    auto blob = readBinaryFile(path);
    if (blob.empty()) return "";

    auto [ok, plaintext] = decryptBytes(blob, g_dataKey);
    if (ok) return plaintext;

    if (blob.front() == '[' || blob.front() == '{') {
        std::cerr << "AVERTISSEMENT: " << path << " semble être en clair (ancien format) ; "
                  << "il sera chiffré à la prochaine sauvegarde.\n";
        return std::string(blob.begin(), blob.end());
    }

    std::cerr << "ERREUR: impossible de déchiffrer " << path << " (fichier corrompu ou clé invalide).\n";
    return "";
}

// -------------------------------------------------------------
// Hashage des mots de passe (PBKDF2-HMAC-SHA256)
// -------------------------------------------------------------
// Le mot de passe admin n'est jamais stocké en clair, même dans le fichier
// déjà chiffré AES-256-GCM : on stocke un sel aléatoire + un hash PBKDF2,
// ce qui protège aussi en cas de compromission de la clé de chiffrement.
static const int PBKDF2_ITERATIONS = 100000;
static const size_t PBKDF2_HASH_LEN = 32;
static const size_t PBKDF2_SALT_LEN = 16;

std::string toHex(const unsigned char* data, size_t len) {
    static const char* hexDigits = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out += hexDigits[(data[i] >> 4) & 0xF];
        out += hexDigits[data[i] & 0xF];
    }
    return out;
}

std::vector<unsigned char> fromHex(const std::string& hex) {
    auto hexVal = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    std::vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out.push_back(static_cast<unsigned char>((hexVal(hex[i]) << 4) | hexVal(hex[i + 1])));
    }
    return out;
}

std::string generateSaltHex() {
    unsigned char salt[PBKDF2_SALT_LEN];
    RAND_bytes(salt, static_cast<int>(PBKDF2_SALT_LEN));
    return toHex(salt, PBKDF2_SALT_LEN);
}

std::string pbkdf2Hash(const std::string& password, const std::string& saltHex) {
    auto salt = fromHex(saltHex);
    unsigned char out[PBKDF2_HASH_LEN];
    PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                       salt.data(), static_cast<int>(salt.size()),
                       PBKDF2_ITERATIONS, EVP_sha256(),
                       static_cast<int>(PBKDF2_HASH_LEN), out);
    return toHex(out, PBKDF2_HASH_LEN);
}

// Comparaison en temps constant pour éviter les attaques par mesure de temps
// lors de la vérification d'un hash de mot de passe.
bool constantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

// -------------------------------------------------------------
// Compte admin (unique) — identifiants persistés chiffrés sur disque
// -------------------------------------------------------------
// Mot de passe initial aléatoire (sans caractères ambigus : 0/O, 1/l/I).
static std::string generateInitialPassword() {
    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const size_t n = sizeof(alphabet) - 1;
    const unsigned limit = 256 - (256 % static_cast<unsigned>(n)); // rejet pour éviter tout biais
    std::string out;
    while (out.size() < 16) {
        unsigned char b;
        if (RAND_bytes(&b, 1) != 1) { std::cerr << "ERREUR: RAND_bytes a échoué.\n"; std::exit(1); }
        if (b < limit) out += alphabet[b % n];
    }
    return out;
}

class AdminAuthManager {
private:
    mutable std::mutex mutex_;
    std::string username_ = DEFAULT_ADMIN_USER;
    std::string saltHex_;
    std::string hashHex_;
    bool mustChangePassword_ = true;

    // Écrit l'état courant sur disque. Doit être appelée avec mutex_ déjà verrouillé.
    void saveInternal() const {
        std::ostringstream oss;
        oss << "{"
            << "\"user\":\"" << jsonEscape(username_) << "\","
            << "\"salt\":\"" << saltHex_ << "\","
            << "\"hash\":\"" << hashHex_ << "\","
            << "\"mustChangePassword\":" << (mustChangePassword_ ? "true" : "false")
            << "}";
        writeEncryptedFile(AUTH_FILE, oss.str());
    }

    // Définit un nouveau mot de passe aléatoire (mutex_ déjà verrouillé) et
    // l'affiche UNE fois dans la sortie standard (logs du conteneur).
    void resetToRandomPasswordLocked(const std::string& reason) {
        std::string pass = generateInitialPassword();
        saltHex_ = generateSaltHex();
        hashHex_ = pbkdf2Hash(pass, saltHex_);
        mustChangePassword_ = true;
        saveInternal();
        std::cout << "\n==============================================================\n"
                  << " " << reason << "\n"
                  << "   Identifiant  : " << username_ << "\n"
                  << "   Mot de passe : " << pass << "\n"
                  << " Il ne sera plus jamais affiché. Changement obligatoire à la\n"
                  << " première connexion.\n"
                  << "==============================================================\n" << std::endl;
    }

public:
    struct LoginResult { bool ok; bool mustChangePassword; };

    // Charge le compte admin depuis AUTH_FILE, ou l'initialise au tout premier
    // démarrage (mot de passe aléatoire ou CHECKER_ADMIN_PASSWORD).
    void load() {
        std::string json = readEncryptedFile(AUTH_FILE);
        std::lock_guard<std::mutex> lock(mutex_);
        if (json.empty()) {
            username_ = DEFAULT_ADMIN_USER;
            const char* envPass = std::getenv("CHECKER_ADMIN_PASSWORD");
            if (envPass && *envPass) {
                std::string p = envPass;
                if (p.size() >= MIN_PASSWORD_LEN && p.size() <= 256 && !isWeakPassword(p, username_)) {
                    saltHex_ = generateSaltHex();
                    hashHex_ = pbkdf2Hash(p, saltHex_);
                    mustChangePassword_ = true;
                    saveInternal();
                    std::cout << "Compte admin initialisé avec le mot de passe fourni par CHECKER_ADMIN_PASSWORD "
                                 "(changement obligatoire à la première connexion).\n";
                    return;
                }
                std::cerr << "ATTENTION: CHECKER_ADMIN_PASSWORD ignoré (8 caractères minimum, 256 maximum, "
                             "et pas un mot de passe trivial). Un mot de passe aléatoire est généré à la place.\n";
            }
            resetToRandomPasswordLocked("COMPTE ADMINISTRATEUR CRÉÉ (premier démarrage)");
            return;
        }
        std::string u = getJsonStringField(json, "user");
        std::string s = getJsonStringField(json, "salt");
        std::string h = getJsonStringField(json, "hash");
        if (!u.empty()) username_ = u;
        if (!s.empty()) saltHex_ = s;
        if (!h.empty()) hashHex_ = h;
        mustChangePassword_ = getJsonBoolField(json, "mustChangePassword", true);

        // Installation créée par une ancienne version et jamais sécurisée : le
        // mot de passe "admin123" est public (code source) -> on le remplace.
        if (constantTimeEquals(pbkdf2Hash(LEGACY_DEFAULT_ADMIN_PASS, saltHex_), hashHex_)) {
            resetToRandomPasswordLocked("LE MOT DE PASSE PAR DÉFAUT (admin123) ÉTAIT ENCORE ACTIF : IL A ÉTÉ REMPLACÉ");
        }
    }

    std::string getUsername() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return username_;
    }

    // "legacyPass" = mot de passe tel que l'ancien parseur JSON le lisait. Si
    // seul celui-ci correspond au hash enregistré, la connexion est acceptée et
    // le hash est immédiatement recalculé avec le vrai mot de passe.
    LoginResult verifyLogin(const std::string& user, const std::string& pass, const std::string& legacyPass) {
        std::lock_guard<std::mutex> lock(mutex_);
        // Le hash est TOUJOURS calculé, même si l'identifiant est faux, pour ne
        // pas révéler par le temps de réponse si l'identifiant existe.
        const bool userOk = constantTimeEquals(user, username_);
        bool passOk = constantTimeEquals(pbkdf2Hash(pass, saltHex_), hashHex_);
        if (userOk && !passOk && legacyPass != pass &&
            constantTimeEquals(pbkdf2Hash(legacyPass, saltHex_), hashHex_)) {
            saltHex_ = generateSaltHex();
            hashHex_ = pbkdf2Hash(pass, saltHex_);
            saveInternal();
            passOk = true;
        }
        if (!userOk || !passOk) return { false, false };
        return { true, mustChangePassword_ };
    }

    bool verifyPassword(const std::string& pass, const std::string& legacyPass) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (constantTimeEquals(pbkdf2Hash(pass, saltHex_), hashHex_)) return true;
        return legacyPass != pass && constantTimeEquals(pbkdf2Hash(legacyPass, saltHex_), hashHex_);
    }

    void changePassword(const std::string& newPass) {
        std::lock_guard<std::mutex> lock(mutex_);
        saltHex_ = generateSaltHex();
        hashHex_ = pbkdf2Hash(newPass, saltHex_);
        mustChangePassword_ = false;
        saveInternal();
    }
};

AdminAuthManager g_adminAuth;

// -------------------------------------------------------------
// Sessions — jetons Bearer aléatoires générés à chaque connexion
// -------------------------------------------------------------
// Contrairement à un token fixe codé en dur dans le binaire, un jeton de
// session aléatoire par connexion :
//  - n'est jamais visible dans le code source,
//  - devient inutilisable si le processus redémarre (toutes les sessions
//    sont alors invalidées, ce qui force une reconnexion),
//  - peut être révoqué individuellement (déconnexion, changement de mot de passe).
// Durée de vie des sessions : expiration après inactivité, et durée maximale
// absolue quoi qu'il arrive (un jeton volé ne reste donc pas valable
// indéfiniment).
static const int SESSION_IDLE_TIMEOUT_SEC = 8 * 3600;
static const int SESSION_MAX_LIFETIME_SEC = 24 * 3600;
static const size_t SESSION_MAX_COUNT = 200;

struct SessionInfo {
    std::chrono::steady_clock::time_point created;
    std::chrono::steady_clock::time_point lastSeen;
    bool mustChangePassword;
};

enum class SessionState { INVALID, PASSWORD_CHANGE_REQUIRED, ACTIVE };

std::mutex g_tokenMutex;
std::map<std::string, SessionInfo> g_sessions;

std::string generateSessionToken() {
    unsigned char buf[32];
    if (RAND_bytes(buf, static_cast<int>(sizeof(buf))) != 1) {
        std::cerr << "ERREUR: RAND_bytes a échoué.\n";
        std::exit(1);
    }
    return toHex(buf, sizeof(buf));
}

static bool sessionExpired(const SessionInfo& s, std::chrono::steady_clock::time_point now) {
    return now - s.lastSeen > std::chrono::seconds(SESSION_IDLE_TIMEOUT_SEC) ||
           now - s.created > std::chrono::seconds(SESSION_MAX_LIFETIME_SEC);
}

// Doit être appelée avec g_tokenMutex verrouillé.
static void purgeExpiredSessionsLocked() {
    auto now = std::chrono::steady_clock::now();
    for (auto it = g_sessions.begin(); it != g_sessions.end();) {
        if (sessionExpired(it->second, now)) it = g_sessions.erase(it);
        else ++it;
    }
}

void addSessionToken(const std::string& token, bool mustChangePassword) {
    std::lock_guard<std::mutex> lock(g_tokenMutex);
    purgeExpiredSessionsLocked();
    while (g_sessions.size() >= SESSION_MAX_COUNT) {
        auto oldest = g_sessions.begin();
        for (auto it = g_sessions.begin(); it != g_sessions.end(); ++it)
            if (it->second.lastSeen < oldest->second.lastSeen) oldest = it;
        g_sessions.erase(oldest);
    }
    auto now = std::chrono::steady_clock::now();
    g_sessions[token] = { now, now, mustChangePassword };
}

// touch = true : la requête compte comme une activité (prolonge l'inactivité).
SessionState lookupSession(const std::string& token, bool touch) {
    if (token.empty()) return SessionState::INVALID;
    std::lock_guard<std::mutex> lock(g_tokenMutex);
    auto it = g_sessions.find(token);
    if (it == g_sessions.end()) return SessionState::INVALID;
    auto now = std::chrono::steady_clock::now();
    if (sessionExpired(it->second, now)) {
        g_sessions.erase(it);
        return SessionState::INVALID;
    }
    if (touch) it->second.lastSeen = now;
    return it->second.mustChangePassword ? SessionState::PASSWORD_CHANGE_REQUIRED : SessionState::ACTIVE;
}

void removeSessionToken(const std::string& token) {
    std::lock_guard<std::mutex> lock(g_tokenMutex);
    g_sessions.erase(token);
}

// Invalide toutes les sessions sauf celle en cours (utilisé après un
// changement de mot de passe, pour déconnecter les autres appareils/onglets).
// La session conservée n'a plus à changer son mot de passe.
void clearOtherSessionTokens(const std::string& keepToken) {
    std::lock_guard<std::mutex> lock(g_tokenMutex);
    auto it = g_sessions.find(keepToken);
    bool had = (it != g_sessions.end());
    SessionInfo keep{};
    if (had) keep = it->second;
    g_sessions.clear();
    if (had) {
        keep.mustChangePassword = false;
        g_sessions[keepToken] = keep;
    }
}

// -------------------------------------------------------------
// Tickets d'accès au flux temps réel (SSE)
// -------------------------------------------------------------
// L'API EventSource du navigateur ne permet pas d'envoyer l'en-tête
// Authorization. Plutôt que de mettre le vrai jeton de session dans l'URL
// (visible dans les journaux de proxys, l'historique, etc.), le client demande
// d'abord un ticket à usage unique valable 30 secondes, et c'est ce ticket qui
// figure dans l'URL.
struct EventTicket {
    std::string sessionToken;
    std::chrono::steady_clock::time_point expires;
};
std::mutex g_ticketMutex;
std::map<std::string, EventTicket> g_eventTickets;
static const int EVENT_TICKET_TTL_SEC = 30;

std::string createEventTicket(const std::string& sessionToken) {
    unsigned char buf[24];
    if (RAND_bytes(buf, static_cast<int>(sizeof(buf))) != 1) {
        std::cerr << "ERREUR: RAND_bytes a échoué.\n";
        std::exit(1);
    }
    std::string ticket = toHex(buf, sizeof(buf));
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(g_ticketMutex);
    for (auto it = g_eventTickets.begin(); it != g_eventTickets.end();) {
        if (it->second.expires <= now) it = g_eventTickets.erase(it);
        else ++it;
    }
    if (g_eventTickets.size() >= 500) g_eventTickets.clear();
    g_eventTickets[ticket] = { sessionToken, now + std::chrono::seconds(EVENT_TICKET_TTL_SEC) };
    return ticket;
}

// Renvoie le jeton de session associé (et détruit le ticket), ou "" si le
// ticket est inconnu, déjà utilisé ou expiré.
std::string consumeEventTicket(const std::string& ticket) {
    if (ticket.empty()) return "";
    std::lock_guard<std::mutex> lock(g_ticketMutex);
    auto it = g_eventTickets.find(ticket);
    if (it == g_eventTickets.end()) return "";
    EventTicket t = it->second;
    g_eventTickets.erase(it);
    if (t.expires <= std::chrono::steady_clock::now()) return "";
    return t.sessionToken;
}

// -------------------------------------------------------------
// Anti brute-force sur /api/login et /api/change-password
// -------------------------------------------------------------
// Le blocage est PAR ADRESSE IP : avant, un blocage global permettait à
// n'importe qui de verrouiller le compte admin en continu en envoyant de
// faux mots de passe. Chaque série de 5 échecs bloque l'IP 60 s, puis la durée
// double à chaque nouvelle série (plafond 15 min). Réinitialisé après un succès.
struct LoginAttemptInfo {
    int failures = 0;
    int lockRounds = 0;
    std::chrono::steady_clock::time_point lockedUntil{};
    std::chrono::steady_clock::time_point lastActivity{};
};
std::mutex g_loginMutex;
std::map<std::string, LoginAttemptInfo> g_loginAttempts;
static const int MAX_FAILED_LOGIN_ATTEMPTS = 5;
static const int LOGIN_LOCKOUT_BASE_SECONDS = 60;
static const int LOGIN_LOCKOUT_MAX_SECONDS = 900;

// Secondes restantes avant la fin du blocage de cette IP (0 = non bloquée).
int loginLockRemainingSeconds(const std::string& ip) {
    std::lock_guard<std::mutex> lock(g_loginMutex);
    auto it = g_loginAttempts.find(ip);
    if (it == g_loginAttempts.end()) return 0;
    auto now = std::chrono::steady_clock::now();
    if (now >= it->second.lockedUntil) return 0;
    auto left = std::chrono::duration_cast<std::chrono::seconds>(it->second.lockedUntil - now).count();
    return static_cast<int>(left) + 1;
}

void registerFailedLogin(const std::string& ip) {
    std::lock_guard<std::mutex> lock(g_loginMutex);
    auto now = std::chrono::steady_clock::now();
    if (g_loginAttempts.size() > 2000) {
        for (auto it = g_loginAttempts.begin(); it != g_loginAttempts.end();) {
            if (it->second.lockedUntil <= now && now - it->second.lastActivity > std::chrono::hours(1))
                it = g_loginAttempts.erase(it);
            else ++it;
        }
    }
    auto& a = g_loginAttempts[ip];
    a.lastActivity = now;
    a.failures++;
    if (a.failures >= MAX_FAILED_LOGIN_ATTEMPTS) {
        long secs = LOGIN_LOCKOUT_BASE_SECONDS;
        for (int i = 0; i < a.lockRounds && secs < LOGIN_LOCKOUT_MAX_SECONDS; ++i) secs *= 2;
        if (secs > LOGIN_LOCKOUT_MAX_SECONDS) secs = LOGIN_LOCKOUT_MAX_SECONDS;
        a.lockedUntil = now + std::chrono::seconds(secs);
        a.lockRounds++;
        a.failures = 0;
    }
}

void registerSuccessfulLogin(const std::string& ip) {
    std::lock_guard<std::mutex> lock(g_loginMutex);
    g_loginAttempts.erase(ip);
}

#ifdef _WIN32
bool checkNetworkTarget(const std::string& hostOrIp, int port, int timeoutMs) {
    (void)port; // le port reste informatif : le test de connectivité est un vrai ping ICMP
    // Dernier rempart : jamais d'hôte invalide (option "-f", caractères spéciaux...)
    // transmis à ping, même si une donnée ancienne ou importée en contenait un.
    if (!isValidHostOrIp(hostOrIp)) return false;
    if (hostOrIp.empty()) return false;

    int timeoutMsArg = std::max(1, timeoutMs);

    // ping.exe sous Windows attend le délai en millisecondes (-w) et n'a pas
    // besoin d'un shell : on construit la ligne de commande sans passer par
    // cmd.exe pour éviter tout risque d'injection.
    std::string cmdLine = "ping.exe -n 1 -w " + std::to_string(timeoutMsArg) + " " + hostOrIp;

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags |= STARTF_USESTDHANDLES;

    // Redirige stdout/stderr du processus enfant vers NUL pour ne rien afficher.
    HANDLE hNul = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_WRITE | FILE_SHARE_READ,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    si.hStdOutput = hNul;
    si.hStdError = hNul;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    // CreateProcess peut modifier le buffer de la ligne de commande : on lui
    // passe une copie mutable (std::string garantit un buffer contigu ici).
    BOOL ok = CreateProcessA(nullptr, cmdLine.data(), nullptr, nullptr, TRUE,
                              CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (hNul != INVALID_HANDLE_VALUE) CloseHandle(hNul);
    if (!ok) return false;

    DWORD waitResult = WaitForSingleObject(pi.hProcess, static_cast<DWORD>(timeoutMsArg) + 2000);
    bool success = false;
    if (waitResult == WAIT_OBJECT_0) {
        DWORD exitCode = 1;
        if (GetExitCodeProcess(pi.hProcess, &exitCode)) success = (exitCode == 0);
    } else {
        TerminateProcess(pi.hProcess, 1); // ping.exe bloqué au-delà du délai attendu
    }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return success;
}
#else
bool checkNetworkTarget(const std::string& hostOrIp, int port, int timeoutMs) {
    (void)port; // le port reste informatif : le test de connectivité est un vrai ping ICMP
    // Dernier rempart : jamais d'hôte invalide (option "-f", caractères spéciaux...)
    // transmis à ping, même si une donnée ancienne ou importée en contenait un.
    if (!isValidHostOrIp(hostOrIp)) return false;
    if (hostOrIp.empty()) return false;

    int timeoutSec = std::max(1, (timeoutMs + 999) / 1000);

    pid_t pid = fork();
    if (pid < 0) return false;

    if (pid == 0) {
        // Processus enfant : on masque la sortie de ping, puis on l'exécute.
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        std::string timeoutStr = std::to_string(timeoutSec);
        // execlp ne passe jamais par un shell : hostOrIp est transmis tel quel comme
        // argument, jamais interprété -> pas de risque d'injection de commande.
        execlp("ping", "ping", "-c", "1", "-W", timeoutStr.c_str(), "--", hostOrIp.c_str(), (char*)nullptr);
        _exit(127); // atteint seulement si execlp échoue (ex: binaire ping introuvable)
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
#endif

// -------------------------------------------------------------
// Modélisation géométrique (Point, PointSet, Shape)
// -------------------------------------------------------------

struct Point {
    double x;
    double y;
    Point(double x = 0, double y = 0) : x(x), y(y) {}
};

class PointSet {
private:
    std::vector<Point> pts;
public:
    void add(const Point& p) { pts.push_back(p); }
    void addAll(const PointSet& other) {
        for (const auto& p : other.pts) {
            pts.push_back(p);
        }
    }
    size_t size() const { return pts.size(); }
    const std::vector<Point>& getPoints() const { return pts; }
};

class Shape {
public:
    virtual ~Shape() = default;
    virtual PointSet getPointSet() const = 0;
    virtual void move(double dx, double dy) = 0;
};

// Modèle de représentation d'un Site sous forme de bloc carré bleu à bords arrondis
class SiteRepresentation : public Shape {
protected:
    Point origin;
    double width;
    double height;
    std::string backgroundColor; // Ex: "#1e40af" ou "blue"
    std::string logoUrl;         // URL ou identifiant de l'icône/logo

public:
    SiteRepresentation(Point origin, double width, double height, 
                       std::string bgColor = "#1e40af", std::string logoUrl = "")
        : origin(origin), width(width), height(height), 
          backgroundColor(std::move(bgColor)), logoUrl(std::move(logoUrl)) {}

    void move(double dx, double dy) override {
        origin.x += dx;
        origin.y += dy;
    }

    void setLogoUrl(const std::string& url) { logoUrl = url; }
    std::string getLogoUrl() const { return logoUrl; }
    std::string getBackgroundColor() const { return backgroundColor; }

    // Génère l'ensemble des points en simulant les coins arrondis
    PointSet getPointSet() const override {
        PointSet pts;
        int minX = static_cast<int>(origin.x);
        int maxX = static_cast<int>(origin.x + width);
        int minY = static_cast<int>(origin.y);
        int maxY = static_cast<int>(origin.y + height);

        for (int x = minX; x <= maxX; ++x) {
            for (int y = minY; y <= maxY; ++y) {
                // Ignore les 4 coins extrêmes pour arrondir la forme
                bool isCorner = (x == minX && y == minY) || (x == maxX && y == minY) ||
                                (x == minX && y == maxY) || (x == maxX && y == maxY);
                if (!isCorner) {
                    pts.add(Point(x, y));
                }
            }
        }
        return pts;
    }
};

class CompositeShape : public Shape {
private:
    std::vector<std::shared_ptr<Shape>> shapes;

public:
    void add(std::shared_ptr<Shape> s) {
        shapes.push_back(s);
    }

    PointSet getPointSet() const override {
        PointSet result;
        for (const auto& s : shapes) {
            result.addAll(s->getPointSet());
        }
        return result;
    }

    void move(double dx, double dy) override {
        for (auto& s : shapes) {
            s->move(dx, dy);
        }
    }
};


// Informations transmises quand un équipement change d'état de connectivité
// (panne : transition CONNECTE/INCONNU -> DECONNECTE, ou rétablissement :
// transition DECONNECTE -> CONNECTE), pour déclenchement d'une alerte mail.
struct AlertInfo {
    bool shouldAlert = false;
    bool isRecovery = false;   // false = passage en panne, true = rétablissement
    std::string machineName;
    std::string hostOrIp;
    std::string siteId;
    std::string firstFailureTime; // heure de la 1ère erreur de la panne concernée
    std::string eventTime;        // heure du basculement (panne détectée, ou rétablissement)

    // Résultat brut du test de connectivité qui vient d'être effectué (rempli à
    // CHAQUE ping réellement exécuté, indépendamment du seuil d'alerte), utilisé
    // pour journaliser individuellement toutes les erreurs, même les plus petites.
    bool pingChecked = false;
    bool pingOk = false;
    int consecutiveFailures = 0;
    // Vrai uniquement quand le statut affiché (CONNECTE/DECONNECTE/INCONNU) vient
    // réellement de changer suite à ce ping, pour ne notifier les postes connectés
    // (voir /api/events) que lorsqu'il y a réellement quelque chose de nouveau à
    // afficher, et non à chaque ping individuel.
    bool statusChanged = false;
};

class Machine {
private:
    std::string id;
    std::string siteId;
    std::string hostOrIp;
    std::string name;
    std::string type;
    int port;
    int pingIntervalSec;
    int errorThreshold;
    bool simulate;
    bool isGateway;
    std::string size;
    double x;
    double y;
    std::string parentMachineId;

    mutable std::mutex stateMutex;
    Status status = Status::INCONNU;
    int consecutiveFailures = 0;
    std::string lastCheckTime = "jamais";
    std::string firstFailureTime = ""; // heure de la 1ère erreur de ping de la panne en cours
    bool alertSent = false;            // évite de renvoyer un mail à chaque ping tant que la panne dure
    std::chrono::steady_clock::time_point lastCheckPoint;

public:
    Machine(std::string id, std::string siteId, std::string hostOrIp, std::string name,
            std::string type, int port = 80, int pingIntervalSec = 10,
            bool simulate = true, bool isGateway = false, std::string size = "medium", double x = 140, double y = 140,
            int errorThreshold = 1, std::string parentMachineId = "")
        : id(std::move(id)), siteId(std::move(siteId)), hostOrIp(std::move(hostOrIp)),
          name(std::move(name)), type(std::move(type)), port(port),
          pingIntervalSec(pingIntervalSec < 1 ? 1 : (pingIntervalSec > 86400 ? 86400 : pingIntervalSec)),
          errorThreshold(errorThreshold < 1 ? 1 : (errorThreshold > 1000 ? 1000 : errorThreshold)),
          simulate(simulate), isGateway(isGateway), size(std::move(size)), x(x), y(y),
          parentMachineId(std::move(parentMachineId)) {
        lastCheckPoint = std::chrono::steady_clock::now() - std::chrono::seconds(pingIntervalSec + 1);
    }

    std::string getId() const { return id; }
    std::string getSiteId() const { return siteId; }
    std::string getType() const { return type; }
    std::string getName() const { return name; }
    std::string getHostOrIp() const { return hostOrIp; }
    bool getIsGateway() const { return isGateway; }
    std::string getParentMachineId() const {
        std::lock_guard<std::mutex> lock(stateMutex);
        return parentMachineId;
    }
    void clearParentMachineId() {
        std::lock_guard<std::mutex> lock(stateMutex);
        parentMachineId.clear();
    }
    
    void setPosition(double nx, double ny) {
        std::lock_guard<std::mutex> lock(stateMutex);
        x = nx; y = ny;
    }

    void setSize(const std::string& newSize) {
        std::lock_guard<std::mutex> lock(stateMutex);
        size = newSize;
    }

    // Met à jour les informations générales de l'équipement (formulaire de modification).
    // Le compteur d'échecs consécutifs et le statut sont remis à zéro car l'hôte/le
    // seuil de tolérance peuvent avoir changé.
    void setDetails(const std::string& newSiteId, const std::string& newName, const std::string& newType,
                     const std::string& newHostOrIp, int newPort, int newPingIntervalSec,
                     int newErrorThreshold, bool newIsGateway, const std::string& newSize,
                     const std::string& newParentMachineId) {
        std::lock_guard<std::mutex> lock(stateMutex);
        siteId = newSiteId;
        name = newName;
        type = newType;
        hostOrIp = newHostOrIp;
        port = newPort;
        pingIntervalSec = newPingIntervalSec < 1 ? 1 : (newPingIntervalSec > 86400 ? 86400 : newPingIntervalSec);
        errorThreshold = newErrorThreshold < 1 ? 1 : (newErrorThreshold > 1000 ? 1000 : newErrorThreshold);
        isGateway = newIsGateway;
        size = newSize;
        parentMachineId = newParentMachineId;
        consecutiveFailures = 0;
        status = Status::INCONNU;
        firstFailureTime = "";
        alertSent = false;
    }

    Status getStatus() const {
        std::lock_guard<std::mutex> lock(stateMutex);
        return status;
    }

    bool shouldCheckNow() const {
        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - lastCheckPoint).count();
        return elapsed >= pingIntervalSec;
    }

    // Effectue le test de connectivité si l'intervalle configuré est écoulé, met à
    // jour le statut, et renvoie un AlertInfo indiquant si une alerte mail doit être
    // envoyée : soit lors de la transition vers DECONNECTE (panne), soit lors du
    // retour à CONNECTE après une panne (rétablissement) — une seule fois par évènement.
    AlertInfo checkConnection() {
        AlertInfo alert;
        if (!shouldCheckNow()) return alert;

        bool ok = false;
        if (simulate) {
            static thread_local std::mt19937 gen(std::random_device{}());
            std::uniform_int_distribution<> dis(1, 100);
            ok = (dis(gen) <= 85);
        } else {
            ok = checkNetworkTarget(hostOrIp, port, 600);
        }

        std::lock_guard<std::mutex> lock(stateMutex);
        Status previousStatus = status;
        // Conservée avant réinitialisation, pour pouvoir indiquer dans le mail de
        // rétablissement depuis quand l'équipement était en panne.
        std::string downSince = firstFailureTime;
        if (ok) {
            consecutiveFailures = 0;
            status = Status::CONNECTE;
            firstFailureTime = "";
            alertSent = false;
        } else {
            if (consecutiveFailures == 0) {
                // Mémorise l'heure de la toute première erreur de ping de cette panne.
                firstFailureTime = nowString();
            }
            consecutiveFailures++;
            // On ne passe en rouge (DECONNECTE) qu'une fois le nombre d'erreurs
            // consécutives configuré (errorThreshold) atteint.
            if (consecutiveFailures >= errorThreshold) {
                status = Status::DECONNECTE;
            }
        }
        lastCheckTime = nowString();
        lastCheckPoint = std::chrono::steady_clock::now();

        alert.pingChecked = true;
        alert.pingOk = ok;
        alert.consecutiveFailures = consecutiveFailures;
        alert.statusChanged = (status != previousStatus);

        // Anomalie détectée : on ne déclenche l'alerte qu'à l'instant précis où
        // l'équipement bascule en panne (pas à chaque ping suivant tant qu'il reste coupé).
        if (status == Status::DECONNECTE && previousStatus != Status::DECONNECTE && !alertSent) {
            alertSent = true;
            alert.shouldAlert = true;
            alert.isRecovery = false;
            alert.machineName = name;
            alert.hostOrIp = hostOrIp;
            alert.siteId = siteId;
            alert.firstFailureTime = firstFailureTime;
            alert.eventTime = lastCheckTime;
        } else if (status == Status::CONNECTE && previousStatus == Status::DECONNECTE) {
            // Rétablissement : l'équipement était en panne (rouge) et vient de
            // répondre à nouveau au ping.
            alert.shouldAlert = true;
            alert.isRecovery = true;
            alert.machineName = name;
            alert.hostOrIp = hostOrIp;
            alert.siteId = siteId;
            alert.firstFailureTime = downSince;
            alert.eventTime = lastCheckTime;
        }
        return alert;
    }

    std::string toJson() const {
        std::lock_guard<std::mutex> lock(stateMutex);
        std::ostringstream oss;
        oss << "{"
            << "\"id\":\"" << jsonEscape(id) << "\","
            << "\"siteId\":\"" << jsonEscape(siteId) << "\","
            << "\"hostOrIp\":\"" << jsonEscape(hostOrIp) << "\","
            << "\"name\":\"" << jsonEscape(name) << "\","
            << "\"type\":\"" << jsonEscape(type) << "\"," 
            << "\"size\":\"" << jsonEscape(size) << "\","
            << "\"port\":" << port << ","
            << "\"pingInterval\":" << pingIntervalSec << ","
            << "\"errorThreshold\":" << errorThreshold << ","
            << "\"failCount\":" << consecutiveFailures << ","
            << "\"isGateway\":" << (isGateway ? "true" : "false") << ","
            << "\"parentMachineId\":\"" << jsonEscape(parentMachineId) << "\","
            << "\"x\":" << std::fixed << std::setprecision(2) << x << ","
            << "\"y\":" << std::fixed << std::setprecision(2) << y << ","
            << "\"status\":\"" << statusToString(status) << "\","
            << "\"lastCheck\":\"" << jsonEscape(lastCheckTime) << "\","
            << "\"firstFailureTime\":\"" << jsonEscape(firstFailureTime) << "\""
            << "}";
        return oss.str();
    }
};

class Site : public SiteRepresentation {
private:
    std::string id;
    std::string name;

public:
    Site(std::string id, std::string name, double x, double y, 
         std::string logoUrl = "", double width = 80, double height = 80)
        : SiteRepresentation(Point(x, y), width, height, "#1e40af", logoUrl),
          id(std::move(id)), name(std::move(name)) {}

    std::string getId() const { return id; }
    std::string getName() const { return name; }
    double getX() const { return origin.x; }
    double getY() const { return origin.y; }
    void setPosition(double nx, double ny) { origin.x = nx; origin.y = ny; }
    void setDetails(const std::string& newName, const std::string& newLogoUrl) {
        name = newName;
        logoUrl = newLogoUrl;
    }

    std::string toJson() const {
        std::ostringstream oss;
        oss << "{"
            << "\"id\":\"" << jsonEscape(id) << "\","
            << "\"name\":\"" << jsonEscape(name) << "\","
            << "\"x\":" << std::fixed << std::setprecision(2) << origin.x << ","
            << "\"y\":" << std::fixed << std::setprecision(2) << origin.y << ","
            << "\"width\":" << std::fixed << std::setprecision(2) << width << ","
            << "\"height\":" << std::fixed << std::setprecision(2) << height << ","
            << "\"backgroundColor\":\"" << jsonEscape(backgroundColor) << "\","
            << "\"logoUrl\":\"" << jsonEscape(logoUrl) << "\""
            << "}";
        return oss.str();
    }
};



class SiteLink {
private:
    std::string id;
    std::string siteAId;
    std::string siteBId;

public:
    SiteLink(std::string id, std::string siteAId, std::string siteBId)
        : id(std::move(id)), siteAId(std::move(siteAId)), siteBId(std::move(siteBId)) {}

    std::string getId() const { return id; }
    std::string getSiteAId() const { return siteAId; }
    std::string getSiteBId() const { return siteBId; }

    std::string toJson() const {
        std::ostringstream oss;
        oss << "{"
            << "\"id\":\"" << jsonEscape(id) << "\","
            << "\"siteAId\":\"" << jsonEscape(siteAId) << "\","
            << "\"siteBId\":\"" << jsonEscape(siteBId) << "\""
            << "}";
        return oss.str();
    }
};

class WhiteboardManager {
private:
    mutable std::mutex mutex_;
    std::vector<std::shared_ptr<Site>> sites;
    std::vector<std::shared_ptr<Machine>> machines;
    std::vector<std::shared_ptr<SiteLink>> links;

public:
    std::shared_ptr<Site> addSite(std::shared_ptr<Site> s) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            sites.push_back(s);
        }
        saveToFile();
        return s;
    }

    std::shared_ptr<Machine> addMachine(std::shared_ptr<Machine> m) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            machines.push_back(m);
        }
        saveToFile();
        return m;
    }

    std::shared_ptr<SiteLink> addLink(std::shared_ptr<SiteLink> l) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            links.push_back(l);
        }
        saveToFile();
        return l;
    }

    bool updateSitePosition(const std::string& siteId, double x, double y) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& s : sites) {
                if (s->getId() == siteId) {
                    s->setPosition(x, y);
                    found = true;
                    break;
                }
            }
        }
        if (found) saveToFile();
        return found;
    }

    bool updateMachinePosition(const std::string& machineId, double x, double y) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& m : machines) {
                if (m->getId() == machineId) {
                    m->setPosition(x, y);
                    found = true;
                    break;
                }
            }
        }
        if (found) saveToFile();
        return found;
    }

    bool updateSiteDetails(const std::string& siteId, const std::string& name, const std::string& logoUrl) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& s : sites) {
                if (s->getId() == siteId) {
                    s->setDetails(name, logoUrl);
                    found = true;
                    break;
                }
            }
        }
        if (found) saveToFile();
        return found;
    }

    bool updateMachineSize(const std::string& machineId, const std::string& size) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& m : machines) {
                if (m->getId() == machineId) {
                    m->setSize(size);
                    found = true;
                    break;
                }
            }
        }
        if (found) saveToFile();
        return found;
    }

    bool updateMachineDetails(const std::string& machineId, const std::string& siteId, const std::string& name,
                               const std::string& type, const std::string& hostOrIp, int port, int pingIntervalSec,
                               int errorThreshold, bool isGateway, const std::string& size,
                               const std::string& parentMachineId) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& m : machines) {
                if (m->getId() == machineId) {
                    m->setDetails(siteId, name, type, hostOrIp, port, pingIntervalSec, errorThreshold, isGateway, size, parentMachineId);
                    found = true;
                    break;
                }
            }
        }
        if (found) saveToFile();
        return found;
    }

    bool machineExists(const std::string& machineId) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::any_of(machines.begin(), machines.end(),
                            [&](const auto& m) { return m->getId() == machineId; });
    }

    bool siteExists(const std::string& siteId) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return std::any_of(sites.begin(), sites.end(),
                            [&](const auto& s) { return s->getId() == siteId; });
    }

    // Renvoie le nom du site correspondant, ou l'identifiant tel quel si introuvable
    // (utilisé pour composer le contenu du mail d'alerte).
    std::string getSiteName(const std::string& siteId) const {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& s : sites) {
            if (s->getId() == siteId) return s->getName();
        }
        return siteId;
    }

    bool removeMachine(const std::string& machineId) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto before = machines.size();
            machines.erase(std::remove_if(machines.begin(), machines.end(),
                            [&](const auto& m) { return m->getId() == machineId; }),
                            machines.end());
            found = machines.size() != before;
            // Un équipement supprimé ne doit pas laisser de références orphelines :
            // les équipements qui lui étaient reliés visuellement retombent sur leur site.
            if (found) {
                for (auto& m : machines) {
                    if (m->getParentMachineId() == machineId) {
                        m->clearParentMachineId();
                    }
                }
            }
        }
        if (found) saveToFile();
        return found;
    }

    bool removeLink(const std::string& linkId) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto before = links.size();
            links.erase(std::remove_if(links.begin(), links.end(),
                        [&](const auto& l) { return l->getId() == linkId; }),
                        links.end());
            found = links.size() != before;
        }
        if (found) saveToFile();
        return found;
    }

    bool removeSite(const std::string& siteId) {
        bool found = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto before = sites.size();
            sites.erase(std::remove_if(sites.begin(), sites.end(),
                        [&](const auto& s) { return s->getId() == siteId; }),
                        sites.end());
            found = sites.size() != before;
            std::vector<std::string> removedMachineIds;
            for (const auto& m : machines) {
                if (m->getSiteId() == siteId) removedMachineIds.push_back(m->getId());
            }
            machines.erase(std::remove_if(machines.begin(), machines.end(),
                            [&](const auto& m) { return m->getSiteId() == siteId; }),
                            machines.end());
            // Un site supprimé emporte avec lui ses liens graphiques
            links.erase(std::remove_if(links.begin(), links.end(),
                        [&](const auto& l) { return l->getSiteAId() == siteId || l->getSiteBId() == siteId; }),
                        links.end());
            // Les équipements restants qui étaient reliés visuellement à un équipement
            // supprimé avec ce site retombent sur leur propre site.
            if (!removedMachineIds.empty()) {
                for (auto& m : machines) {
                    auto pid = m->getParentMachineId();
                    if (!pid.empty() && std::find(removedMachineIds.begin(), removedMachineIds.end(), pid) != removedMachineIds.end()) {
                        m->clearParentMachineId();
                    }
                }
            }
        }
        if (found) saveToFile();
        return found;
    }

    std::vector<std::shared_ptr<Machine>> getMachines() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return machines;
    }

    std::string sitesToJson() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::ostringstream oss;
        oss << "[";
        for (size_t i = 0; i < sites.size(); ++i) {
            oss << sites[i]->toJson();
            if (i + 1 < sites.size()) oss << ",";
        }
        oss << "]";
        return oss.str();
    }

    std::string machinesToJson() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::ostringstream oss;
        oss << "[";
        for (size_t i = 0; i < machines.size(); ++i) {
            oss << machines[i]->toJson();
            if (i + 1 < machines.size()) oss << ",";
        }
        oss << "]";
        return oss.str();
    }

    std::string linksToJson() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::ostringstream oss;
        oss << "[";
        for (size_t i = 0; i < links.size(); ++i) {
            oss << links[i]->toJson();
            if (i + 1 < links.size()) oss << ",";
        }
        oss << "]";
        return oss.str();
    }

    // Écrit l'état courant (sites + machines + liens) sur disque, chiffré (AES-256-GCM).
    void saveToFile() const {
        writeEncryptedFile(SITES_FILE, sitesToJson());
        writeEncryptedFile(MACHINES_FILE, machinesToJson());
        writeEncryptedFile(LINKS_FILE, linksToJson());
    }

    // Recharge l'état depuis les fichiers chiffrés sur disque, s'ils existent.
    // Retourne true si des données ont été restaurées.
    bool loadFromFile() {
        std::string sitesJson = readEncryptedFile(SITES_FILE);
        std::string machinesJson = readEncryptedFile(MACHINES_FILE);
        if (sitesJson.empty()) return false;

        std::vector<std::shared_ptr<Site>> loadedSites;
        for (const auto& obj : splitJsonObjects(sitesJson)) {
            std::string id = getJsonStringField(obj, "id");
            std::string name = getJsonStringField(obj, "name");
            std::string logoUrl = getJsonStringField(obj, "logoUrl");
            double x = getJsonNumberField(obj, "x", 100);
            double y = getJsonNumberField(obj, "y", 100);
            double width = getJsonNumberField(obj, "width", 80);
            double height = getJsonNumberField(obj, "height", 80);
            if (id.empty()) continue;
            loadedSites.push_back(std::make_shared<Site>(id, name, x, y, logoUrl, width, height));
        }

        std::vector<std::shared_ptr<Machine>> loadedMachines;
        for (const auto& obj : splitJsonObjects(machinesJson)) {
            std::string id = getJsonStringField(obj, "id");
            std::string siteId = getJsonStringField(obj, "siteId");
            std::string hostOrIp = getJsonStringField(obj, "hostOrIp");
            std::string name = getJsonStringField(obj, "name");
            std::string type = getJsonStringField(obj, "type");
            std::string size = getJsonStringField(obj, "size");
            int port = static_cast<int>(getJsonNumberField(obj, "port", 80));
            int interval = static_cast<int>(getJsonNumberField(obj, "pingInterval", 10));
            int errorThreshold = static_cast<int>(getJsonNumberField(obj, "errorThreshold", 1));
            if (errorThreshold < 1) errorThreshold = 1;
            bool isGw = getJsonBoolField(obj, "isGateway", false);
            double x = getJsonNumberField(obj, "x", 150);
            double y = getJsonNumberField(obj, "y", 150);
            std::string parentMachineId = getJsonStringField(obj, "parentMachineId");
            if (id.empty()) continue;
            if (size.empty()) size = "medium";
            loadedMachines.push_back(std::make_shared<Machine>(id, siteId, hostOrIp, name, type, port, interval, false, isGw, size, x, y, errorThreshold, parentMachineId));
        }

        std::string linksJson = readEncryptedFile(LINKS_FILE);
        std::vector<std::shared_ptr<SiteLink>> loadedLinks;
        for (const auto& obj : splitJsonObjects(linksJson)) {
            std::string id = getJsonStringField(obj, "id");
            std::string siteAId = getJsonStringField(obj, "siteAId");
            std::string siteBId = getJsonStringField(obj, "siteBId");
            if (id.empty() || siteAId.empty() || siteBId.empty()) continue;
            loadedLinks.push_back(std::make_shared<SiteLink>(id, siteAId, siteBId));
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            sites = std::move(loadedSites);
            machines = std::move(loadedMachines);
            links = std::move(loadedLinks);
        }
        return true;
    }
};

// -------------------------------------------------------------
// Journal des erreurs (logs) — une entrée par échec de ping individuel
// (même le plus petit, avant la bascule en rouge) et par rétablissement,
// rattachée à l'équipement concerné pour affichage via le menu de la machine.
//
// Pensé pour tenir à l'échelle de centaines d'équipements :
//  - le plafond du nombre d'entrées conservées est appliqué PAR MACHINE (et
//    non globalement) : une panne massive touchant beaucoup d'équipements en
//    même temps ne peut donc pas écraser l'historique des autres.
//  - l'écriture sur disque (sérialisation + chiffrement de tout le fichier)
//    n'est PAS faite à chaque erreur individuelle, mais regroupée ("debounce")
//    par un thread dédié qui ne réécrit le fichier qu'une fois par seconde,
//    et seulement s'il y a effectivement du nouveau. Ça évite qu'un incident
//    touchant des centaines de machines en simultané ne génère des centaines
//    de réécritures complètes du fichier au pire moment.
// -------------------------------------------------------------
struct LogEntry {
    std::string id;
    uint64_t seq = 0; // ordre d'émission, utilisé pour trier/tronquer précisément
    std::string machineId;
    std::string machineName;
    std::string siteId;
    std::string hostOrIp;
    std::string level;   // "ERROR" (échec de ping) ou "INFO" (rétablissement)
    std::string message;
    std::string time;

    std::string toJson() const {
        std::ostringstream oss;
        oss << "{"
            << "\"id\":\"" << jsonEscape(id) << "\","
            << "\"seq\":" << seq << ","
            << "\"machineId\":\"" << jsonEscape(machineId) << "\","
            << "\"machineName\":\"" << jsonEscape(machineName) << "\","
            << "\"siteId\":\"" << jsonEscape(siteId) << "\","
            << "\"hostOrIp\":\"" << jsonEscape(hostOrIp) << "\","
            << "\"level\":\"" << jsonEscape(level) << "\","
            << "\"message\":\"" << jsonEscape(message) << "\","
            << "\"time\":\"" << jsonEscape(time) << "\""
            << "}";
        return oss.str();
    }
};

class LogManager {
private:
    mutable std::mutex mutex_;
    // Une file par équipement : le plafond ci-dessous s'applique indépendamment
    // à chacune, donc le nombre total de logs conservés grandit avec le nombre
    // de machines (ce qui est voulu), sans qu'une seule machine très bavarde ne
    // puisse noyer l'historique des autres.
    std::map<std::string, std::deque<LogEntry>> byMachine;
    static const size_t MAX_ENTRIES_PER_MACHINE = 300;

    std::atomic<uint64_t> seqCounter_{0};
    std::atomic<bool> dirty_{false};
    std::atomic<bool> stopFlush_{false};
    std::thread flushThread_;

    // Sérialise l'état courant (à appeler avec mutex_ déjà verrouillé, ou sur
    // une copie) et l'écrit sur disque, chiffré. Séparé de saveToFile() pour
    // pouvoir construire le JSON hors verrou (I/O + chiffrement potentiellement
    // lents) tout en ne bloquant les autres threads que le temps de la copie.
    std::string buildJsonLocked() const {
        std::vector<const LogEntry*> all;
        for (const auto& kv : byMachine) {
            for (const auto& e : kv.second) all.push_back(&e);
        }
        std::sort(all.begin(), all.end(), [](const LogEntry* a, const LogEntry* b) { return a->seq < b->seq; });
        std::ostringstream oss;
        oss << "[";
        for (size_t i = 0; i < all.size(); ++i) {
            oss << all[i]->toJson();
            if (i + 1 < all.size()) oss << ",";
        }
        oss << "]";
        return oss.str();
    }

public:
    void addLog(const std::string& machineId, const std::string& machineName, const std::string& siteId,
                const std::string& hostOrIp, const std::string& level, const std::string& message) {
        LogEntry e;
        e.seq = seqCounter_.fetch_add(1);
        e.id = "log_" + std::to_string(e.seq);
        e.machineId = machineId;
        e.machineName = machineName;
        e.siteId = siteId;
        e.hostOrIp = hostOrIp;
        e.level = level;
        e.message = message;
        e.time = nowString();
        {
            std::lock_guard<std::mutex> lock(mutex_);
            auto& dq = byMachine[machineId];
            dq.push_back(e);
            while (dq.size() > MAX_ENTRIES_PER_MACHINE) dq.pop_front();
        }
        // La sauvegarde effective est laissée au thread de flush périodique
        // (voir flushLoop()) : on se contente ici de signaler qu'il y a du neuf.
        dirty_.store(true, std::memory_order_relaxed);
    }

    // Renvoie les entrées les plus récentes d'abord, éventuellement filtrées sur
    // un équipement précis (machineIdFilter vide = tous les équipements).
    std::string logsToJson(const std::string& machineIdFilter, size_t limit = 300) const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<const LogEntry*> filtered;
        if (machineIdFilter.empty()) {
            for (const auto& kv : byMachine) {
                for (const auto& e : kv.second) filtered.push_back(&e);
            }
        } else {
            auto it = byMachine.find(machineIdFilter);
            if (it != byMachine.end()) {
                for (const auto& e : it->second) filtered.push_back(&e);
            }
        }
        std::sort(filtered.begin(), filtered.end(),
                  [](const LogEntry* a, const LogEntry* b) { return a->seq < b->seq; });
        size_t start = (filtered.size() > limit) ? (filtered.size() - limit) : 0;
        std::ostringstream oss;
        oss << "[";
        bool first = true;
        for (size_t i = filtered.size(); i-- > start; ) {
            if (!first) oss << ",";
            oss << filtered[i]->toJson();
            first = false;
        }
        oss << "]";
        return oss.str();
    }

    // Écrit immédiatement sur disque si (et seulement si) de nouvelles entrées
    // sont arrivées depuis le dernier flush. Appelée périodiquement par le
    // thread de flush, et une dernière fois à l'arrêt du serveur pour ne pas
    // perdre la dernière seconde de logs.
    void flushIfDirty() {
        if (!dirty_.exchange(false, std::memory_order_relaxed)) return;
        std::string json;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            json = buildJsonLocked();
        }
        writeEncryptedFile(LOGS_FILE, json);
    }

    void startFlushThread() {
        flushThread_ = std::thread([this]() {
            while (!stopFlush_.load(std::memory_order_relaxed)) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
                flushIfDirty();
            }
        });
    }

    // À appeler à l'arrêt du serveur : stoppe le thread de flush périodique et
    // effectue un dernier flush pour ne perdre aucune entrée récente.
    void stopFlushThread() {
        stopFlush_.store(true, std::memory_order_relaxed);
        if (flushThread_.joinable()) flushThread_.join();
        flushIfDirty();
    }

    void loadFromFile() {
        std::string json = readEncryptedFile(LOGS_FILE);
        if (json.empty()) return;
        std::map<std::string, std::deque<LogEntry>> loaded;
        uint64_t maxSeq = 0;
        uint64_t fallbackSeq = 0;
        for (const auto& obj : splitJsonObjects(json)) {
            LogEntry e;
            e.id = getJsonStringField(obj, "id");
            // "seq" n'existe pas dans d'éventuels anciens fichiers de logs : on
            // retombe alors sur l'ordre d'apparition dans le fichier.
            double seqField = getJsonNumberField(obj, "seq", -1);
            e.seq = (seqField >= 0) ? static_cast<uint64_t>(seqField) : fallbackSeq;
            e.machineId = getJsonStringField(obj, "machineId");
            e.machineName = getJsonStringField(obj, "machineName");
            e.siteId = getJsonStringField(obj, "siteId");
            e.hostOrIp = getJsonStringField(obj, "hostOrIp");
            e.level = getJsonStringField(obj, "level");
            e.message = getJsonStringField(obj, "message");
            e.time = getJsonStringField(obj, "time");
            if (e.id.empty()) continue;
            fallbackSeq++;
            if (e.seq > maxSeq) maxSeq = e.seq;
            auto& dq = loaded[e.machineId];
            dq.push_back(e);
            while (dq.size() > MAX_ENTRIES_PER_MACHINE) dq.pop_front();
        }
        std::lock_guard<std::mutex> lock(mutex_);
        byMachine = std::move(loaded);
        seqCounter_.store(maxSeq + 1, std::memory_order_relaxed);
    }
};

LogManager g_logs;

// Découpe une liste d'adresses e-mail séparées par des virgules et/ou
// points-virgules (ex: "a@x.fr, b@x.fr;c@x.fr") en adresses individuelles,
// en retirant les espaces superflus et les entrées vides.
std::vector<std::string> splitEmailList(const std::string& raw) {
    std::vector<std::string> out;
    std::string current;
    auto flush = [&]() {
        size_t start = current.find_first_not_of(" \t\r\n");
        size_t end = current.find_last_not_of(" \t\r\n");
        if (start != std::string::npos && end != std::string::npos) {
            out.push_back(current.substr(start, end - start + 1));
        }
        current.clear();
    };
    for (char c : raw) {
        if (c == ',' || c == ';') {
            flush();
        } else {
            current += c;
        }
    }
    flush();
    return out;
}

// -------------------------------------------------------------
// Paramètres d'alerte mail (relais SMTP) — persistés chiffrés sur disque
// -------------------------------------------------------------
class AlertSettingsManager {
private:
    mutable std::mutex mutex_;
    std::string relayHost = "";
    int relayPort = 25;
    std::string fromEmail = "supervision@example.local";
    std::string toEmail = "";

public:
    struct Snapshot {
        std::string relayHost;
        int relayPort;
        std::string fromEmail;
        std::string toEmail;
        bool isConfigured() const { return !relayHost.empty() && !toEmail.empty(); }
    };

    Snapshot get() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return { relayHost, relayPort, fromEmail, toEmail };
    }

    void update(const std::string& newRelayHost, int newRelayPort,
                const std::string& newFromEmail, const std::string& newToEmail) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            relayHost = newRelayHost;
            relayPort = newRelayPort;
            fromEmail = newFromEmail;
            toEmail = newToEmail;
        }
        save();
    }

    std::string toJson() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::ostringstream oss;
        oss << "{"
            << "\"relayHost\":\"" << jsonEscape(relayHost) << "\","
            << "\"relayPort\":" << relayPort << ","
            << "\"fromEmail\":\"" << jsonEscape(fromEmail) << "\","
            << "\"toEmail\":\"" << jsonEscape(toEmail) << "\""
            << "}";
        return oss.str();
    }

    void save() const {
        writeEncryptedFile(SETTINGS_FILE, toJson());
    }

    void load() {
        std::string json = readEncryptedFile(SETTINGS_FILE);
        if (json.empty()) return;
        std::lock_guard<std::mutex> lock(mutex_);
        relayHost = getJsonStringField(json, "relayHost");
        relayPort = static_cast<int>(getJsonNumberField(json, "relayPort", 25));
        std::string f = getJsonStringField(json, "fromEmail");
        if (!f.empty()) fromEmail = f;
        toEmail = getJsonStringField(json, "toEmail");
    }
};

AlertSettingsManager g_alertSettings;

// -------------------------------------------------------------
// Client SMTP minimal (texte clair, sans authentification), pensé pour un
// relais SMTP interne/de confiance comme c'est l'usage classique pour ce
// type d'outil de supervision. Ne gère ni STARTTLS ni AUTH.
// -------------------------------------------------------------

// Lit une réponse SMTP (potentiellement multi-lignes "250-...\r\n...250 ...\r\n")
// et renvoie le code à 3 chiffres trouvé sur la dernière ligne, ou -1 en cas d'erreur/timeout.
int smtpReadResponse(socket_t sock, std::string* fullOut = nullptr) {
    std::string buffer;
    char chunk[512];
    while (true) {
        int n = recv(sock, chunk, sizeof(chunk), 0);
        if (n <= 0) return -1;
        buffer.append(chunk, static_cast<size_t>(n));
        if (buffer.size() > 65536) return -1; // garde-fou anti-abus

        // On attend une ligne complète (terminée par \r\n) avant d'analyser.
        if (buffer.size() >= 2 && buffer.compare(buffer.size() - 2, 2, "\r\n") == 0) {
            size_t searchEnd = buffer.size() - 2; // début du \r\n terminal
            size_t prevBreak = (searchEnd == 0) ? std::string::npos : buffer.rfind("\r\n", searchEnd - 1);
            size_t lineStart = (prevBreak == std::string::npos) ? 0 : prevBreak + 2;
            // Une réponse SMTP multi-lignes utilise "250-..." pour les lignes intermédiaires
            // et "250 ..." (espace) pour la dernière. On s'arrête uniquement sur la dernière.
            if (buffer.size() - lineStart >= 4 && buffer[lineStart + 3] == ' ') {
                break;
            }
            // Sinon : ligne de continuation, on continue à lire la suite de la réponse.
        }
    }
    if (fullOut) *fullOut = buffer;
    if (buffer.size() < 3) return -1;
    try { return std::stoi(buffer.substr(0, 3)); } catch (...) { return -1; }
}

bool smtpSendCommand(socket_t sock, const std::string& cmd) {
    std::string line = cmd + "\r\n";
    return send(sock, line.c_str(), static_cast<int>(line.size()), 0) == static_cast<int>(line.size());
}

// Protocole SMTP (RFC 5321) : toute ligne du corps du message qui commencerait
// par un point doit être doublée ("." -> "..") pour ne pas être confondue avec
// la séquence "\r\n.\r\n" qui termine la commande DATA. Sans cela, un corps de
// message contenant par exemple une ligne "." tronquerait silencieusement le
// mail chez certains relais SMTP.
std::string smtpDotStuff(const std::string& body) {
    std::ostringstream out;
    bool atLineStart = true;
    for (char c : body) {
        if (atLineStart && c == '.') out << '.';
        out << c;
        atLineStart = (c == '\n');
    }
    return out.str();
}

// Encode un en-tête (Subject, ...) selon RFC 2047 dès qu'il contient des
// caractères non-ASCII (accents, etc.). Contrairement au corps du message,
// les en-têtes SMTP ne peuvent pas contenir d'UTF-8 brut de façon fiable :
// sans cet encodage, Outlook et d'autres clients affichent un objet
// d'e-mail garbled (mojibake) dès qu'il contient un accent.
std::string mimeEncodeHeader(const std::string& rawText) {
    // Aucun retour à la ligne dans un en-tête : sinon on pourrait y injecter
    // d'autres en-têtes (Bcc: ...) ou un faux corps de message.
    const std::string text = sanitizeText(rawText, 300);
    bool needsEncoding = false;
    for (unsigned char c : text) { if (c > 127) { needsEncoding = true; break; } }
    if (!needsEncoding) return text;

    static const char* b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string encoded;
    int val = 0, valb = -6;
    for (unsigned char c : text) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            encoded.push_back(b64chars[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) encoded.push_back(b64chars[((val << 8) >> (valb + 8)) & 0x3F]);
    while (encoded.size() % 4) encoded.push_back('=');

    return "=?UTF-8?B?" + encoded + "?=";
}

// Envoie un mail via le relais SMTP configuré. Renvoie true en cas de succès ;
// en cas d'échec, errorOut contient une explication (utile pour le bouton "Tester").
// "body" ne doit contenir QUE le contenu du message (texte brut ou document HTML
// complet selon isHtml) : les en-têtes MIME/Content-Type sont ajoutés ici, une
// seule fois, pour éviter tout en-tête dupliqué qui casserait le rendu chez le
// destinataire (Outlook, Gmail, etc. n'affichent alors plus que du texte brut).
bool sendSmtpMail(const AlertSettingsManager::Snapshot& cfg, const std::string& subject,
                   const std::string& body, std::string& errorOut, bool isHtml = false) {
    if (cfg.relayHost.empty() || cfg.toEmail.empty()) {
        errorOut = "Relais SMTP ou adresse de destination non configurés.";
        return false;
    }

    std::vector<std::string> recipients;
    for (const auto& r : splitEmailList(cfg.toEmail)) {
        if (isSafeEmailAddress(r)) recipients.push_back(r);
    }
    if (!isSafeEmailAddress(cfg.fromEmail) || !isValidHostOrIp(cfg.relayHost)) {
        errorOut = "Configuration SMTP invalide (adresse d'expédition ou hôte du relais).";
        return false;
    }
    if (recipients.empty()) {
        errorOut = "Aucune adresse de destination valide.";
        return false;
    }

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string portStr = std::to_string(cfg.relayPort);
    int gaiRet = getaddrinfo(cfg.relayHost.c_str(), portStr.c_str(), &hints, &res);
    if (gaiRet != 0 || !res) {
        errorOut = "Impossible de résoudre le relais SMTP '" + cfg.relayHost + "'.";
        return false;
    }

    socket_t sock = INVALID_SOCK;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == INVALID_SOCK) continue;
        struct timeval tv{};
        tv.tv_sec = 8;
#ifdef _WIN32
        // Sous Windows, SO_RCVTIMEO/SO_SNDTIMEO attendent un DWORD en millisecondes,
        // pas une struct timeval.
        DWORD timeoutMs = 8000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeoutMs), sizeof(timeoutMs));
#else
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
        if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) break;
        closeSocket(sock);
        sock = INVALID_SOCK;
    }
    freeaddrinfo(res);

    if (sock == INVALID_SOCK) {
        errorOut = "Connexion au relais SMTP " + cfg.relayHost + ":" + portStr + " impossible.";
        return false;
    }

    auto fail = [&](const std::string& msg) {
        errorOut = msg;
        closeSocket(sock);
        return false;
    };

    if (smtpReadResponse(sock) != 220) return fail("Le relais SMTP n'a pas répondu correctement (bannière).");
    if (!smtpSendCommand(sock, "EHLO Checker") || smtpReadResponse(sock) / 100 != 2) {
        // Certains relais très basiques ne supportent que HELO.
        if (!smtpSendCommand(sock, "HELO Checker") || smtpReadResponse(sock) / 100 != 2)
            return fail("Commande EHLO/HELO refusée par le relais.");
    }
    if (!smtpSendCommand(sock, "MAIL FROM:<" + cfg.fromEmail + ">") || smtpReadResponse(sock) / 100 != 2)
        return fail("Commande MAIL FROM refusée par le relais.");

    // On accepte plusieurs destinataires : une commande RCPT TO par adresse.
    // Si le relais refuse une adresse (invalide, boîte inconnue, etc.), on
    // continue avec les autres plutôt que d'abandonner tout l'envoi ; on
    // échoue seulement si AUCUNE adresse n'a été acceptée.
    std::vector<std::string> acceptedRecipients;
    std::vector<std::string> rejectedRecipients;
    for (const auto& addr : recipients) {
        if (smtpSendCommand(sock, "RCPT TO:<" + addr + ">") && smtpReadResponse(sock) / 100 == 2) {
            acceptedRecipients.push_back(addr);
        } else {
            rejectedRecipients.push_back(addr);
        }
    }
    if (acceptedRecipients.empty())
        return fail("Commande RCPT TO refusée pour toutes les adresses de destination (adresses invalides ?).");

    if (!smtpSendCommand(sock, "DATA") || smtpReadResponse(sock) != 354)
        return fail("Commande DATA refusée par le relais.");

    std::string toHeader;
    for (size_t i = 0; i < acceptedRecipients.size(); ++i) {
        if (i > 0) toHeader += ", ";
        toHeader += acceptedRecipients[i];
    }

    std::ostringstream msg;
    msg << "From: " << cfg.fromEmail << "\r\n"
        << "To: " << toHeader << "\r\n"
        << "Subject: " << mimeEncodeHeader(subject) << "\r\n"
        << "Date: " << nowString() << "\r\n"
        << "MIME-Version: 1.0\r\n"
        << "Content-Type: " << (isHtml ? "text/html" : "text/plain") << "; charset=UTF-8\r\n"
        << "Content-Transfer-Encoding: 8bit\r\n"
        << "\r\n"
        << smtpDotStuff(body) << "\r\n"
        << ".";
    if (!smtpSendCommand(sock, msg.str()) || smtpReadResponse(sock) / 100 != 2)
        return fail("Le relais a refusé le message (échec après DATA).");

    smtpSendCommand(sock, "QUIT");
    closeSocket(sock);

    // Envoi réussi pour au moins un destinataire ; on signale néanmoins les
    // adresses refusées via errorOut pour information (l'appelant peut choisir
    // de l'ignorer ou de l'afficher comme avertissement).
    if (!rejectedRecipients.empty()) {
        std::string rejectedList;
        for (size_t i = 0; i < rejectedRecipients.size(); ++i) {
            if (i > 0) rejectedList += ", ";
            rejectedList += rejectedRecipients[i];
        }
        errorOut = "Adresse(s) refusée(s) par le relais : " + rejectedList;
    }
    return true;
}

// Compose et envoie le mail d'alerte pour un équipement qui vient de changer d'état :
// passage en panne (isRecovery = false) ou rétablissement (isRecovery = true).
void sendStatusAlertEmail(const AlertInfo& info, const std::string& siteName) {
    auto cfg = g_alertSettings.get();
    if (!cfg.isConfigured()) return; // alertes non configurées : rien à faire

    // Couleurs & textes selon le statut (Panne vs Rétablissement).
    std::string primaryColor = info.isRecovery ? "#16a34a" : "#dc2626"; // Vert / Rouge lisibles sur fond clair
    std::string badgeBg      = info.isRecovery ? "#dcfce7" : "#fee2e2"; // Fonds clairs pour badges
    std::string statusBadge  = info.isRecovery ? "RÉTABLISSEMENT" : "ANOMALIE DÉTECTÉE";
    std::string statusTitle  = info.isRecovery ? "Équipement de nouveau en ligne" : "Anomalie de connexion détectée";

    std::string subject;
    if (info.isRecovery) {
        subject = "[Checker] Rétablissement : " + info.machineName;
    } else {
        subject = "[Checker] Anomalie détectée : " + info.machineName;
    }

    // Corps de l'e-mail structuré sur fond clair.
    std::ostringstream body;
    body << "<!DOCTYPE html>"
         << "<html>"
         << "<head>"
         << "<meta charset=\"UTF-8\">"
         << "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
         << "<!--[if mso]><style>table {border-collapse:collapse;}</style><![endif]-->"
         << "</head>"
         << "<body style=\"margin:0; padding:0; background-color:#f1f5f9;\">"
         << "<table role=\"presentation\" width=\"100%\" border=\"0\" cellspacing=\"0\" cellpadding=\"0\" bgcolor=\"#f1f5f9\" style=\"background-color:#f1f5f9;\">"
         << "  <tr>"
         << "    <td align=\"center\" style=\"padding:20px 12px;\">"
         << "      <table role=\"presentation\" width=\"600\" border=\"0\" cellspacing=\"0\" cellpadding=\"0\" bgcolor=\"#ffffff\" style=\"width:600px; max-width:600px; background-color:#ffffff; border:1px solid #e2e8f0; border-radius:10px;\">"

         // En-tête (Topbar aux couleurs du header de l'application #213a8f)
         << "        <tr>"
         << "          <td bgcolor=\"#213a8f\" style=\"background-color:#213a8f; padding:16px 20px; text-align:left; border-radius:10px 10px 0 0;\">"
         << "            <span style=\"font-family:Arial, Helvetica, sans-serif; font-size:14px; font-weight:bold; letter-spacing:1px; color:#ffffff; text-transform:uppercase;\">"
         << "              Checker"
         << "            </span>"
         << "          </td>"
         << "        </tr>"

         // Contenu principal
         << "        <tr>"
         << "          <td style=\"padding:24px; background-color:#ffffff;\" bgcolor=\"#ffffff\">"

         // Badge de statut (Vert / Rouge)
         << "            <table role=\"presentation\" border=\"0\" cellspacing=\"0\" cellpadding=\"0\">"
         << "              <tr>"
         << "                <td bgcolor=\"" << badgeBg << "\" style=\"background-color:" << badgeBg << "; border:1px solid " << primaryColor << "; border-radius:4px; padding:4px 10px; font-family:Arial, Helvetica, sans-serif; font-size:11px; font-weight:bold; letter-spacing:1px; text-transform:uppercase; color:" << primaryColor << ";\">"
         <<                    statusBadge
         << "                </td>"
         << "              </tr>"
         << "            </table>"

         << "            <table role=\"presentation\" width=\"100%\" border=\"0\" cellspacing=\"0\" cellpadding=\"0\"><tr><td style=\"height:16px; line-height:16px; font-size:1px;\">&nbsp;</td></tr></table>"

         << "            <h2 style=\"margin:0 0 16px 0; font-family:Arial, Helvetica, sans-serif; color:#1e293b; font-size:18px;\">" << statusTitle << "</h2>"
         << "            <p style=\"margin:0 0 20px 0; font-family:Arial, Helvetica, sans-serif; font-size:13px; color:#475569; line-height:1.5;\">"
         << (info.isRecovery ? "Un équipement précédemment signalé hors ligne est de nouveau en ligne sur Checker."
                             : "Une anomalie de connexion a été détectée sur Checker.")
         << "            </p>"

         // Tableau des détails de l'équipement (fond gris très clair)
         << "            <table role=\"presentation\" width=\"100%\" border=\"0\" cellspacing=\"0\" cellpadding=\"6\" bgcolor=\"#f8fafc\" style=\"background-color:#f8fafc; border:1px solid #e2e8f0; border-radius:6px; font-family:Arial, Helvetica, sans-serif; font-size:13px;\">"
         << "              <tr><td style=\"color:#64748b; text-transform:uppercase; font-size:11px; width:40%;\">Équipement</td><td style=\"color:#1e293b; font-weight:bold;\">" << htmlEscape(info.machineName) << "</td></tr>"
         << "              <tr><td style=\"color:#64748b; text-transform:uppercase; font-size:11px;\">IP / Hôte</td><td style=\"color:#1e293b; font-family:'Courier New', monospace;\">" << htmlEscape(info.hostOrIp) << "</td></tr>"
         << "              <tr><td style=\"color:#64748b; text-transform:uppercase; font-size:11px;\">Site</td><td style=\"color:#1e293b;\">" << htmlEscape(siteName) << "</td></tr>"

         << (info.isRecovery
            ? "<tr><td style=\"color:#64748b; text-transform:uppercase; font-size:11px;\">Panne depuis</td><td style=\"color:#dc2626; font-family:'Courier New', monospace;\">" + info.firstFailureTime + "</td></tr>"
              "<tr><td style=\"color:#64748b; text-transform:uppercase; font-size:11px;\">Rétabli le</td><td style=\"color:#16a34a; font-family:'Courier New', monospace;\">" + info.eventTime + "</td></tr>"
            : "<tr><td style=\"color:#64748b; text-transform:uppercase; font-size:11px;\">Première erreur</td><td style=\"color:#dc2626; font-family:'Courier New', monospace;\">" + info.firstFailureTime + "</td></tr>")

         << "            </table>"
         << "          </td>"
         << "        </tr>"

         // Pied de page
         << "        <tr>"
         << "          <td bgcolor=\"#f8fafc\" style=\"background-color:#f8fafc; padding:12px 24px; text-align:center; border-top:1px solid #e2e8f0; font-family:Arial, Helvetica, sans-serif; font-size:11px; color:#64748b; border-radius:0 0 10px 10px;\">"
         << "            Ceci est un message automatique généré par <b>Checker</b>."
         << "          </td>"
         << "        </tr>"
         << "      </table>"
         << "    </td>"
         << "  </tr>"
         << "</table>"
         << "</body>"
         << "</html>";

    std::string err;
    if (!sendSmtpMail(cfg, subject, body.str(), err, true)) {
        std::cerr << "ERREUR envoi mail d'alerte (" << (info.isRecovery ? "rétablissement" : "panne")
                  << ") pour " << info.machineName << " : " << err << "\n";
    }
}

WhiteboardManager g_board;
std::atomic<bool> g_running{true};
httplib::Server* g_svr = nullptr;

// -------------------------------------------------------------
// Notification de changement en temps réel (voir /api/events).
//
// Plutôt que de laisser chaque poste redemander sites/machines/liens toutes
// les X secondes (avec donc jusqu'à X secondes de délai avant de voir la
// modification faite sur un autre poste), le serveur tient un simple compteur
// de révision incrémenté à chaque changement (ajout/suppression/déplacement
// d'un site ou équipement, changement de statut détecté par le ping...).
// Les postes connectés maintiennent une connexion Server-Sent Events ouverte
// (/api/events) qui se réveille immédiatement dès que ce compteur bouge, et
// déclenchent alors un rafraîchissement — sans attendre le prochain cycle de
// sondage périodique.
// -------------------------------------------------------------
std::mutex g_revMutex;
std::condition_variable g_revCv;
std::atomic<uint64_t> g_revision{0};

void notifyDataChanged() {
    g_revision.fetch_add(1, std::memory_order_relaxed);
    g_revCv.notify_all();
}

void handleSigint(int) {
    g_running = false;
    g_revCv.notify_all(); // débloque les connexions /api/events en attente
    if (g_svr) g_svr->stop(); // débloque svr.listen() qui sinon ignore g_running
}

void monitorLoop() {
    while (g_running) {
        for (const auto& m : g_board.getMachines()) {
            AlertInfo alert = m->checkConnection();

            // Journalisation individuelle de CHAQUE erreur de ping, même la plus
            // petite (avant que le seuil de bascule en rouge ne soit atteint), et
            // du rétablissement, pour consultation par équipement (bouton "i").
            if (alert.pingChecked) {
                if (!alert.pingOk) {
                    g_logs.addLog(m->getId(), m->getName(), m->getSiteId(), m->getHostOrIp(), "ERROR",
                        "Ping sans réponse (échec consécutif n°" + std::to_string(alert.consecutiveFailures) + ")");
                } else if (alert.shouldAlert && alert.isRecovery) {
                    g_logs.addLog(m->getId(), m->getName(), m->getSiteId(), m->getHostOrIp(), "INFO",
                        "Équipement de nouveau joignable (rétabli)");
                }
            }

            if (alert.shouldAlert) {
                std::string siteName = g_board.getSiteName(alert.siteId);
                // L'envoi SMTP est fait dans un thread détaché pour ne jamais bloquer
                // la boucle de supervision si le relais est lent ou injoignable.
                std::thread([alert, siteName]() {
                    sendStatusAlertEmail(alert, siteName);
                }).detach();
            }

            // Un équipement vient de passer en ligne/hors ligne : les postes
            // connectés doivent le voir tout de suite, pas au prochain sondage.
            if (alert.statusChanged) {
                notifyDataChanged();
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

// Extrait le jeton Bearer du header Authorization (chaîne vide si absent).
std::string extractBearerToken(const httplib::Request& req) {
    if (!req.has_header("Authorization")) return "";
    std::string auth = req.get_header_value("Authorization");
    std::string prefix = "Bearer ";
    if (auth.rfind(prefix, 0) != 0) return "";
    return auth.substr(prefix.length());
}

// Session valide ET dont le mot de passe n'a plus à être changé. Une session
// ouverte avec un mot de passe temporaire est refusée partout (401) tant que le
// mot de passe n'a pas été changé : l'obligation n'est plus seulement une
// simple fenêtre côté navigateur, qu'on pouvait contourner en appelant l'API.
bool checkAuth(const httplib::Request& req) {
    return lookupSession(extractBearerToken(req), true) == SessionState::ACTIVE;
}

// Réservé à /api/change-password : accepte aussi les sessions "en attente de
// changement de mot de passe".
bool checkAuthAllowPasswordChange(const httplib::Request& req) {
    return lookupSession(extractBearerToken(req), true) != SessionState::INVALID;
}

// Adresse du client. Derrière un reverse proxy (Caddy, Traefik, nginx...) toutes
// les requêtes semblent venir du proxy : avec CHECKER_TRUST_PROXY=1 on lit alors
// la DERNIÈRE entrée de X-Forwarded-For (celle ajoutée par notre propre proxy ;
// les entrées précédentes peuvent être forgées par le client). À n'activer que
// si le serveur n'est joignable QUE via ce proxy.
std::string clientIp(const httplib::Request& req) {
    static const bool trustProxy = [] {
        const char* e = std::getenv("CHECKER_TRUST_PROXY");
        return e && (std::string(e) == "1" || std::string(e) == "true");
    }();
    if (trustProxy && req.has_header("X-Forwarded-For")) {
        std::string xff = req.get_header_value("X-Forwarded-For");
        size_t comma = xff.rfind(',');
        std::string last = comma == std::string::npos ? xff : xff.substr(comma + 1);
        size_t a = last.find_first_not_of(" \t");
        size_t b = last.find_last_not_of(" \t");
        if (a != std::string::npos) {
            last = last.substr(a, b - a + 1);
            bool ok = !last.empty() && last.size() <= 45;
            for (unsigned char c : last) if (!(std::isxdigit(c) || c == '.' || c == ':')) ok = false;
            if (ok) return last;
        }
    }
    return req.remote_addr;
}

int main() {
    std::signal(SIGINT, handleSigint);
    std::signal(SIGTERM, handleSigint); // "docker stop" : arrêt propre + dernière écriture des journaux
#ifndef _WIN32
    umask(077); // fichiers créés lisibles par le seul propriétaire
#endif

    // Le dossier data/ doit exister avant toute lecture/écriture (clé de
    // chiffrement, sites, équipements...). Il correspond au volume Docker
    // persistant : s'il n'existe pas encore (premier démarrage), on le crée.
#ifdef _WIN32
    CreateDirectoryA(DATA_DIR.c_str(), nullptr);
#else
    mkdir(DATA_DIR.c_str(), 0700);
#endif

#ifdef _WIN32
    // Winsock doit être initialisé avant tout appel socket() / getaddrinfo() (SMTP).
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "ERREUR: échec de l'initialisation de Winsock.\n";
        return 1;
    }
#endif

    // La clé de chiffrement doit être chargée avant toute lecture/écriture de données.
    g_dataKey = loadOrCreateDataKey();

    // Garde-fou : si des données chiffrées existent déjà mais que la clé chargée
    // ne permet pas de les lire (mauvaise clé, data.key perdu ou remplacé, faute
    // de frappe dans CHECKER_DATA_KEY...), on REFUSE de démarrer. Sans cela
    // l'application repartirait d'un compte et de données vierges, puis
    // écraserait les vraies données à la prochaine sauvegarde.
    for (const std::string& f : { AUTH_FILE, SITES_FILE, MACHINES_FILE, LINKS_FILE, SETTINGS_FILE, LOGS_FILE }) {
        auto blob = readBinaryFile(f);
        if (blob.empty()) continue;
        if (blob.front() == '[' || blob.front() == '{') continue; // ancien format en clair, chiffré à la prochaine sauvegarde
        if (!decryptBytes(blob, g_dataKey).first) {
            std::cerr << "ERREUR: impossible de déchiffrer " << f << " avec la clé de chiffrement actuelle.\n"
                         "  -> La clé est-elle la bonne (CHECKER_DATA_KEY / CHECKER_DATA_KEY_FILE / data/data.key) ?\n"
                         "  -> Le fichier est-il corrompu ? Restaurez une sauvegarde.\n"
                         "Arrêt pour ne pas écraser vos données. Rien n'a été modifié.\n";
            return 1;
        }
    }
    g_adminAuth.load();
    g_alertSettings.load();
    g_logs.loadFromFile();
    g_logs.startFlushThread();

    bool restored = g_board.loadFromFile();
    if (!restored) {
        std::cout << "Aucune sauvegarde trouvée, données de démonstration créées.\n";
    } else {
        std::cout << "Données restaurées depuis " << SITES_FILE << " et " << MACHINES_FILE << ".\n";
    }

    std::thread monitorThread(monitorLoop);

    httplib::Server svr;
    g_svr = &svr;

    // --- Fichiers statiques ---------------------------------------------
    // On ne sert QUE le dossier de l'interface web (public/ par défaut). Avant,
    // tout le dossier de travail ("./") était exposé sans authentification, donc
    // data/data.key (clé de chiffrement) et data/data_*.json étaient téléchargeables
    // par n'importe qui. Le démarrage est refusé si le dossier public contient le
    // dossier de données.
    std::string publicDir = "public";
    if (const char* e = std::getenv("CHECKER_PUBLIC_DIR")) { if (*e) publicDir = e; }
#ifndef _WIN32
    {
        char pubReal[PATH_MAX];
        char dataReal[PATH_MAX];
        if (realpath(publicDir.c_str(), pubReal) && realpath(DATA_DIR.c_str(), dataReal)) {
            std::string p = pubReal, d = dataReal;
            if (p != "/" && p.back() == '/') p.pop_back();
            bool exposesData = (p == "/") || d == p || d.rfind(p + "/", 0) == 0;
            if (exposesData) {
                std::cerr << "ERREUR: le dossier public (" << p << ") contient le dossier de données (" << d
                          << ").\nCela exposerait la clé de chiffrement et les données sur le réseau. "
                             "Utilisez un dossier dédié (CHECKER_PUBLIC_DIR).\n";
                return 1;
            }
        }
    }
#endif
    if (!svr.set_mount_point("/", publicDir)) {
        std::cerr << "ATTENTION: dossier d'interface web introuvable (" << publicDir
                  << "). L'API fonctionne mais aucune page ne sera servie.\n";
    }

    svr.set_payload_max_length(2 * 1024 * 1024); // les requêtes sont de petits JSON
    svr.set_read_timeout(15, 0);

    svr.set_post_routing_handler([](const httplib::Request& req, httplib::Response& res) {
        res.set_header("X-Content-Type-Options", "nosniff");
        res.set_header("X-Frame-Options", "DENY");
        res.set_header("Referrer-Policy", "no-referrer");
        res.set_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
        res.set_header("Cross-Origin-Opener-Policy", "same-origin");
        res.set_header("Cross-Origin-Resource-Policy", "same-origin");
        // 'unsafe-inline' pour les scripts reste nécessaire tant que index.html
        // utilise des attributs onclick="..." ; tout le reste est verrouillé sur
        // l'origine du serveur.
        res.set_header("Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
        if (req.path.rfind("/api/", 0) == 0 && !res.has_header("Cache-Control")) {
            res.set_header("Cache-Control", "no-store");
        }
    });

    svr.Post("/api/login", [](const httplib::Request& req, httplib::Response& res) {
        const std::string ip = clientIp(req);
        int wait = loginLockRemainingSeconds(ip);
        if (wait > 0) {
            res.status = 429;
            res.set_header("Retry-After", std::to_string(wait));
            res.set_content(
                "{\"error\":\"Trop de tentatives échouées. Réessayez dans quelques instants.\"}",
                "application/json");
            return;
        }

        std::string user = getJsonStringField(req.body, "user");
        std::string pass = getJsonStringField(req.body, "pass");
        std::string legacyPass = getJsonStringFieldLegacy(req.body, "pass");

        AdminAuthManager::LoginResult result{ false, false };
        if (user.size() <= 128 && pass.size() <= 1024 && legacyPass.size() <= 1024) {
            result = g_adminAuth.verifyLogin(user, pass, legacyPass);
        }
        if (!result.ok) {
            registerFailedLogin(ip);
            std::cerr << "[SECURITE] Échec de connexion depuis " << ip << std::endl;
            res.status = 401;
            res.set_content("{\"error\":\"Identifiants invalides\"}", "application/json");
            return;
        }

        registerSuccessfulLogin(ip);
        std::string token = generateSessionToken();
        addSessionToken(token, result.mustChangePassword);

        std::ostringstream oss;
        oss << "{\"token\":\"" << token << "\",\"mustChangePassword\":"
            << (result.mustChangePassword ? "true" : "false") << "}";
        res.set_content(oss.str(), "application/json");
    });

    svr.Post("/api/logout", [](const httplib::Request& req, httplib::Response& res) {
        std::string token = extractBearerToken(req);
        if (!token.empty()) removeSessionToken(token);
        res.set_content("{\"success\":true}", "application/json");
    });

    svr.Post("/api/change-password", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuthAllowPasswordChange(req)) { res.status = 401; return; }

        // Vérifier le "mot de passe actuel" est un oracle de devinette : il est
        // soumis au même anti brute-force que la connexion.
        const std::string ip = clientIp(req);
        int wait = loginLockRemainingSeconds(ip);
        if (wait > 0) {
            res.status = 429;
            res.set_header("Retry-After", std::to_string(wait));
            res.set_content("{\"error\":\"Trop de tentatives échouées. Réessayez dans quelques instants.\"}", "application/json");
            return;
        }

        std::string currentPass = getJsonStringField(req.body, "currentPassword");
        std::string currentLegacy = getJsonStringFieldLegacy(req.body, "currentPassword");
        std::string newPass = getJsonStringField(req.body, "newPassword");

        if (currentPass.size() > 1024 || currentLegacy.size() > 1024 ||
            !g_adminAuth.verifyPassword(currentPass, currentLegacy)) {
            registerFailedLogin(ip);
            std::cerr << "[SECURITE] Échec de vérification du mot de passe actuel depuis " << ip << std::endl;
            res.status = 401;
            res.set_content("{\"error\":\"Mot de passe actuel incorrect.\"}", "application/json");
            return;
        }
        if (newPass.length() < MIN_PASSWORD_LEN) {
            res.status = 400;
            res.set_content(
                "{\"error\":\"Le nouveau mot de passe doit contenir au moins 8 caractères.\"}",
                "application/json");
            return;
        }
        if (newPass.length() > 256) {
            res.status = 400;
            res.set_content("{\"error\":\"Le nouveau mot de passe est trop long (256 caractères maximum).\"}", "application/json");
            return;
        }
        if (isWeakPassword(newPass, g_adminAuth.getUsername())) {
            res.status = 400;
            res.set_content(
                "{\"error\":\"Ce mot de passe est trop courant ou trop simple. Merci d'en choisir un autre.\"}",
                "application/json");
            return;
        }
        if (newPass == currentPass) {
            res.status = 400;
            res.set_content(
                "{\"error\":\"Le nouveau mot de passe doit être différent de l'ancien.\"}",
                "application/json");
            return;
        }

        g_adminAuth.changePassword(newPass);
        registerSuccessfulLogin(ip);

        // On déconnecte toutes les autres sessions ouvertes ailleurs ; seule
        // celle qui vient de faire la demande reste valide (et n'est plus "en
        // attente de changement de mot de passe").
        clearOtherSessionTokens(extractBearerToken(req));

        res.set_content("{\"success\":true}", "application/json");
    });

    svr.Get("/api/sites", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        res.set_content(g_board.sitesToJson(), "application/json");
    });

    svr.Post("/api/sites", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string name = sanitizeText(getJsonStringField(req.body, "name"), 100);
        std::string logoUrl = sanitizeText(getJsonStringField(req.body, "logoUrl"), 40);
        double x = getJsonNumberField(req.body, "x", 100);
        double y = getJsonNumberField(req.body, "y", 100);

        if (name.empty()) {
            res.status = 400;
            res.set_content("{\"error\":\"Nom requis\"}", "application/json");
            return;
        }

        std::string id = "site_" + std::to_string(std::chrono::system_clock::now().time_since_epoch().count());
        auto site = std::make_shared<Site>(id, name, x, y, logoUrl);
        g_board.addSite(site);
        notifyDataChanged();

        res.set_content(site->toJson(), "application/json");
    });

    svr.Put("/api/sites/position", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = getJsonStringField(req.body, "id");
        double x = getJsonNumberField(req.body, "x", 0);
        double y = getJsonNumberField(req.body, "y", 0);

        if (g_board.updateSitePosition(id, x, y)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Site introuvable\"}", "application/json");
        }
    });

    svr.Put("/api/sites/details", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = getJsonStringField(req.body, "id");
        std::string name = sanitizeText(getJsonStringField(req.body, "name"), 100);
        std::string logoUrl = sanitizeText(getJsonStringField(req.body, "logoUrl"), 40);

        if (name.empty()) {
            res.status = 400;
            res.set_content("{\"error\":\"Nom requis\"}", "application/json");
            return;
        }

        if (g_board.updateSiteDetails(id, name, logoUrl)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Site introuvable\"}", "application/json");
        }
    });

    svr.Delete("/api/sites", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = req.get_param_value("id");
        if (g_board.removeSite(id)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Site introuvable\"}", "application/json");
        }
    });

    svr.Get("/api/links", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        res.set_content(g_board.linksToJson(), "application/json");
    });

    

    svr.Post("/api/links", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string siteAId = getJsonStringField(req.body, "siteAId");
        std::string siteBId = getJsonStringField(req.body, "siteBId");

        if (siteAId.empty() || siteBId.empty() || siteAId == siteBId) {
            res.status = 400;
            res.set_content("{\"error\":\"Deux sites distincts sont requis\"}", "application/json");
            return;
        }
        if (!g_board.siteExists(siteAId) || !g_board.siteExists(siteBId)) {
            res.status = 400;
            res.set_content("{\"error\":\"Site introuvable\"}", "application/json");
            return;
        }

        std::string id = "link_" + std::to_string(std::chrono::system_clock::now().time_since_epoch().count());
        auto link = std::make_shared<SiteLink>(id, siteAId, siteBId);
        g_board.addLink(link);
        notifyDataChanged();

        res.set_content(link->toJson(), "application/json");
    });

    svr.Delete("/api/links", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = req.get_param_value("id");
        if (g_board.removeLink(id)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Lien introuvable\"}", "application/json");
        }
    });

    svr.Get("/api/machines", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        res.set_content(g_board.machinesToJson(), "application/json");
    });

    svr.Post("/api/machines", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string siteId = getJsonStringField(req.body, "siteId");
        std::string name = sanitizeText(getJsonStringField(req.body, "name"), 100);
        std::string type = sanitizeText(getJsonStringField(req.body, "type"), 40);
        std::string hostOrIp = sanitizeText(getJsonStringField(req.body, "hostOrIp"), 253);
        int port = static_cast<int>(getJsonNumberField(req.body, "port", 80));
        int interval = static_cast<int>(getJsonNumberField(req.body, "pingInterval", 10));
        int errorThreshold = static_cast<int>(getJsonNumberField(req.body, "errorThreshold", 1));
        if (errorThreshold < 1) errorThreshold = 1;
        bool isGw = getJsonBoolField(req.body, "isGateway", false);
        double x = getJsonNumberField(req.body, "x", 150);
        double y = getJsonNumberField(req.body, "y", 150);
        std::string parentMachineId = getJsonStringField(req.body, "parentMachineId");

        if (!isValidHostOrIp(hostOrIp)) {
            res.status = 400;
            res.set_content("{\"error\":\"Hôte / IP invalide : lettres, chiffres, points, tirets et deux-points uniquement.\"}", "application/json");
            return;
        }
        if (!g_board.siteExists(siteId)) {
            res.status = 400;
            res.set_content("{\"error\":\"Site parent invalide\"}", "application/json");
            return;
        }
        if (!parentMachineId.empty() && !g_board.machineExists(parentMachineId)) {
            res.status = 400;
            res.set_content("{\"error\":\"Équipement lié introuvable\"}", "application/json");
            return;
        }

        std::string size = normalizeSize(getJsonStringField(req.body, "size"));
        if (size.empty()) size = "medium";
        std::string id = "m_" + std::to_string(std::chrono::system_clock::now().time_since_epoch().count());
        auto machine = std::make_shared<Machine>(id, siteId, hostOrIp, name, type, port, interval, false, isGw, size, x, y, errorThreshold, parentMachineId);
        g_board.addMachine(machine);
        notifyDataChanged();

        res.set_content(machine->toJson(), "application/json");
    });

    svr.Put("/api/machines/details", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = getJsonStringField(req.body, "id");
        std::string siteId = getJsonStringField(req.body, "siteId");
        std::string name = sanitizeText(getJsonStringField(req.body, "name"), 100);
        std::string type = sanitizeText(getJsonStringField(req.body, "type"), 40);
        std::string hostOrIp = sanitizeText(getJsonStringField(req.body, "hostOrIp"), 253);
        int port = static_cast<int>(getJsonNumberField(req.body, "port", 80));
        int interval = static_cast<int>(getJsonNumberField(req.body, "pingInterval", 10));
        int errorThreshold = static_cast<int>(getJsonNumberField(req.body, "errorThreshold", 1));
        if (errorThreshold < 1) errorThreshold = 1;
        bool isGw = getJsonBoolField(req.body, "isGateway", false);
        std::string size = normalizeSize(getJsonStringField(req.body, "size"));
        if (size.empty()) size = "medium";
        std::string parentMachineId = getJsonStringField(req.body, "parentMachineId");

        if (name.empty() || hostOrIp.empty()) {
            res.status = 400;
            res.set_content("{\"error\":\"Le nom et l'adresse IP sont requis\"}", "application/json");
            return;
        }
        if (!isValidHostOrIp(hostOrIp)) {
            res.status = 400;
            res.set_content("{\"error\":\"Hôte / IP invalide : lettres, chiffres, points, tirets et deux-points uniquement.\"}", "application/json");
            return;
        }
        if (!g_board.siteExists(siteId)) {
            res.status = 400;
            res.set_content("{\"error\":\"Site parent invalide\"}", "application/json");
            return;
        }
        if (!parentMachineId.empty()) {
            if (parentMachineId == id) {
                res.status = 400;
                res.set_content("{\"error\":\"Un équipement ne peut pas être relié à lui-même\"}", "application/json");
                return;
            }
            if (!g_board.machineExists(parentMachineId)) {
                res.status = 400;
                res.set_content("{\"error\":\"Équipement lié introuvable\"}", "application/json");
                return;
            }
        }

        if (g_board.updateMachineDetails(id, siteId, name, type, hostOrIp, port, interval, errorThreshold, isGw, size, parentMachineId)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Machine introuvable\"}", "application/json");
        }
    });

    svr.Put("/api/machines/position", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = getJsonStringField(req.body, "id");
        double x = getJsonNumberField(req.body, "x", 0);
        double y = getJsonNumberField(req.body, "y", 0);

        if (g_board.updateMachinePosition(id, x, y)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Machine introuvable\"}", "application/json");
        }
    });

    svr.Put("/api/machines/size", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = getJsonStringField(req.body, "id");
        std::string size = getJsonStringField(req.body, "size");
        if (size != "small" && size != "medium" && size != "large") {
            res.status = 400;
            res.set_content("{\"error\":\"Taille invalide\"}", "application/json");
            return;
        }

        if (g_board.updateMachineSize(id, size)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Machine introuvable\"}", "application/json");
        }
    });

    svr.Delete("/api/machines", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string id = req.get_param_value("id");
        if (g_board.removeMachine(id)) {
            notifyDataChanged();
            res.set_content("{\"success\":true}", "application/json");
        } else {
            res.status = 404;
            res.set_content("{\"error\":\"Machine introuvable\"}", "application/json");
        }
    });

    // Journal des erreurs de ping : passer ?machineId=... pour n'obtenir que
    // l'historique d'un équipement précis (utilisé par le bouton "i"), ou aucun
    // paramètre pour la vue globale "Journaux" du menu latéral.
    svr.Get("/api/logs", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string machineId = req.get_param_value("machineId");
        res.set_content(g_logs.logsToJson(machineId), "application/json");
    });

    // Flux temps réel (Server-Sent Events) : chaque poste connecté garde une
    // requête ouverte ici. Dès qu'un changement survient ailleurs (autre poste,
    // ou passage en ligne/hors ligne détecté par le ping), le serveur réveille
    // immédiatement la connexion et envoie un évènement ; le navigateur
    // déclenche alors un rafraîchissement des données sans attendre le prochain
    // sondage périodique.
    //
    // L'API EventSource ne permet pas d'envoyer l'en-tête Authorization. Le
    // client demande donc d'abord un TICKET à usage unique (30 s) via
    // POST /api/events-ticket, authentifié normalement, et c'est ce ticket -et
    // non le jeton de session- qui figure dans l'URL du flux.
    svr.Post("/api/events-ticket", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string ticket = createEventTicket(extractBearerToken(req));
        res.set_content("{\"ticket\":\"" + ticket + "\"}", "application/json");
    });

    svr.Get("/api/events", [](const httplib::Request& req, httplib::Response& res) {
        std::string sessionToken = consumeEventTicket(req.get_param_value("ticket"));
        if (sessionToken.empty() || lookupSession(sessionToken, false) != SessionState::ACTIVE) {
            res.status = 401;
            return;
        }
        res.set_header("Cache-Control", "no-cache");
        res.set_header("X-Accel-Buffering", "no"); // désactive le buffering d'éventuels proxys inverses
        uint64_t lastSeen = g_revision.load(std::memory_order_relaxed);
        res.set_chunked_content_provider("text/event-stream",
            [lastSeen, sessionToken](size_t /*offset*/, httplib::DataSink& sink) mutable -> bool {
                std::unique_lock<std::mutex> lock(g_revMutex);
                bool changed = g_revCv.wait_for(lock, std::chrono::seconds(20), [&]() {
                    return !g_running.load(std::memory_order_relaxed) ||
                           g_revision.load(std::memory_order_relaxed) != lastSeen;
                });
                lock.unlock();

                if (!g_running.load(std::memory_order_relaxed)) return false;
                // Déconnexion, expiration ou changement de mot de passe ailleurs :
                // on coupe le flux (sans compter ce contrôle comme une activité).
                if (lookupSession(sessionToken, false) != SessionState::ACTIVE) return false;

                std::string chunk;
                if (changed) {
                    lastSeen = g_revision.load(std::memory_order_relaxed);
                    chunk = "data: update\n\n";
                } else {
                    // Simple ping de maintien de connexion (commentaire SSE,
                    // ignoré par EventSource.onmessage côté client).
                    chunk = ": keep-alive\n\n";
                }
                return sink.write(chunk.data(), chunk.size());
            });
    });

    svr.Get("/api/settings", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        res.set_content(g_alertSettings.toJson(), "application/json");
    });

    svr.Put("/api/settings", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        std::string relayHost = sanitizeText(getJsonStringField(req.body, "relayHost"), 253);
        int relayPort = static_cast<int>(getJsonNumberField(req.body, "relayPort", 25));
        std::string fromEmail = sanitizeText(getJsonStringField(req.body, "fromEmail"), 254);
        std::string toEmail = sanitizeText(getJsonStringField(req.body, "toEmail"), 2000);

        if (relayHost.empty() || !isValidHostOrIp(relayHost)) {
            res.status = 400;
            res.set_content("{\"error\":\"L'hôte du relais SMTP est requis et doit être un nom d'hôte ou une IP valide\"}", "application/json");
            return;
        }
        if (relayPort < 1 || relayPort > 65535) {
            res.status = 400;
            res.set_content("{\"error\":\"Port SMTP invalide (1-65535)\"}", "application/json");
            return;
        }
        std::vector<std::string> toEmailList = splitEmailList(toEmail);
        if (toEmailList.empty()) {
            res.status = 400;
            res.set_content("{\"error\":\"Au moins une adresse e-mail de destination est requise\"}", "application/json");
            return;
        }
        for (const auto& addr : toEmailList) {
            if (!isSafeEmailAddress(addr)) {
                res.status = 400;
                res.set_content("{\"error\":\"Adresse e-mail de destination invalide : " + jsonEscape(addr) + "\"}", "application/json");
                return;
            }
        }
        // On normalise en une liste séparée par des virgules pour un stockage cohérent.
        std::string normalizedToEmail;
        for (size_t i = 0; i < toEmailList.size(); ++i) {
            if (i > 0) normalizedToEmail += ", ";
            normalizedToEmail += toEmailList[i];
        }
        toEmail = normalizedToEmail;
        if (!isSafeEmailAddress(fromEmail)) {
            res.status = 400;
            res.set_content("{\"error\":\"Adresse e-mail d'expédition invalide\"}", "application/json");
            return;
        }

        g_alertSettings.update(relayHost, relayPort, fromEmail, toEmail);
        res.set_content(g_alertSettings.toJson(), "application/json");
    });

    // Permet de vérifier depuis l'interface que le relais SMTP configuré fonctionne
    // réellement, en envoyant un mail de test immédiat.
    svr.Post("/api/settings/test", [](const httplib::Request& req, httplib::Response& res) {
        if (!checkAuth(req)) { res.status = 401; return; }
        auto cfg = g_alertSettings.get();
        if (!cfg.isConfigured()) {
            res.status = 400;
            res.set_content("{\"error\":\"Veuillez d'abord enregistrer les paramètres du relais SMTP.\"}", "application/json");
            return;
        }
        std::string err;
        bool ok = sendSmtpMail(cfg,
            "[Checker] Mail de test",
            "Ceci est un mail de test envoyé depuis Checker.\r\n"
            "Si vous recevez ce message, la configuration du relais SMTP est correcte.",
            err);
        if (ok) {
            // "err" peut contenir un avertissement (adresses partiellement refusées)
            // même en cas de succès global.
            res.set_content("{\"success\":true,\"warning\":\"" + jsonEscape(err) + "\"}", "application/json");
        } else {
            res.status = 502;
            res.set_content("{\"error\":\"" + jsonEscape(err) + "\"}", "application/json");
        }
    });

    // Les connexions /api/events (une par poste connecté) restent ouvertes
    // plusieurs secondes en attente d'un changement : on agrandit donc le pool
    // de threads par rapport à la valeur par défaut, pour qu'elles n'empêchent
    // jamais de traiter en parallèle les requêtes API classiques.
    svr.new_task_queue = [] { return new httplib::ThreadPool(32); };

    std::cout << "Serveur de monitoring démarré sur http://localhost:8081" << std::endl;
    svr.listen("0.0.0.0", 8080);

    g_running = false;
    if (monitorThread.joinable()) {
        monitorThread.join();
    }
    // Arrête le thread de flush périodique des logs et effectue une dernière
    // écriture, pour ne pas perdre la dernière seconde d'erreurs à l'arrêt.
    g_logs.stopFlushThread();

#ifdef _WIN32
    WSACleanup();
#endif

    return 0;
}