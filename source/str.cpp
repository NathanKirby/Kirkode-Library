#include "impl/kirkode_str.h"

#include <algorithm> // std::find
#include <mutex>
#include <unordered_map>

static_assert(KIR_VERSION_MAJOR == 2 && KIR_VERSION_MINOR == 9, "Library version mismatch between source and kirkode.h");

// Internal
namespace kir {
	namespace str {
		static std::mutex lock;
		static std::unordered_map<uint8_t, std::string> whitelistMap;
		static std::unordered_map<uint8_t, std::string> blacklistMap;
		static const std::string* internal_get_list(const uint8_t listId, const bool bWhitelist) noexcept {
			const std::unordered_map<uint8_t, std::string>* map = bWhitelist 
				? &whitelistMap 
				: &blacklistMap;
			lock.lock();
			auto it = map->find(listId);
			if (it == map->end()) {
				lock.unlock();
				return nullptr;
			}
			const std::string* p = &it->second;
			lock.unlock();
			return p;
		}
	}
}

// Char Helpers
namespace kir {
	namespace str {
		bool is_digit(const char c) noexcept {
			return (c >= '0' && c <= '9');
		}
		bool is_uppercase_letter(const char c) noexcept {
			return (c >= 'A' && c <= 'Z');
		}
		bool is_lowercase_letter(const char c) noexcept {
			return (c >= 'a' && c <= 'z');
		}
		bool is_letter(const char c) noexcept {
			return is_lowercase_letter(c) || is_uppercase_letter(c);
		}
		char to_uppercase_letter(const char c) noexcept {
			const bool isUppercaseLetter = is_uppercase_letter(c);
			const bool isLowercaseLetter = is_lowercase_letter(c);
			if (!isUppercaseLetter && !isLowercaseLetter) return '?';
			if (isUppercaseLetter) return c;
			return static_cast<char>(static_cast<uint8_t>(c) - 32);
		}
		char to_lowercase_letter(const char c) noexcept {
			const bool isUppercaseLetter = is_uppercase_letter(c);
			const bool isLowercaseLetter = is_lowercase_letter(c);
			if (!isUppercaseLetter && !isLowercaseLetter) return '?';
			if (isLowercaseLetter) return c;
			return static_cast<char>(static_cast<uint8_t>(c) + 32);
		}
	}
}

// String Helpers
namespace kir {
	namespace str {
		bool is_digits_only(const std::string& string, bool allowLeadingSign) noexcept {
			size_t i = string.size();
			if (i == 0) return false;
			do {
				if (!is_digit(string[i - 1])) {
					return false;
				}
				--i;
			} while (i > 1);
			if (allowLeadingSign) {
				if (!is_digit(string[0]) && string[0] != '-') {
					return false;
				}
			}
			else {
				if (!is_digit(string[0])) {
					return false;
				}
			}
			return true;
		}
		bool is_letters_only(const std::string& string) noexcept {
			if (string.empty()) return false;
			for (const char c : string) {
				if (!is_letter(c)) return false;
			}
			return true;
		}
		bool split(const std::string& input, const char delimiter, std::vector<std::string>& outParts) noexcept {
			std::string part;
			try {
				for (const char c : input) {
					if (c == delimiter) {
						if (!part.empty()) {
							outParts.push_back(std::move(part));
							std::string().swap(part);
						}
					}
					else {
						part.push_back(c);
					}
				}
				if (!part.empty()) {
					outParts.push_back(std::move(part));
				}
			}
			catch (...) {
				return false;
			}
			return true;
		}
		bool split(const std::string& input, const std::string& delimiter, std::vector<std::string>& outParts) noexcept {
			if (input.empty()) return false;
			if (delimiter.empty()) return false;
			const char first = delimiter[0];
			const size_t inputSize = input.size();
			const size_t delimiterSize = delimiter.size();
			if (delimiterSize == 1) {
				return split(input, first, outParts);
			}
			else if (inputSize <= delimiterSize) {
				try { outParts.push_back(input); }
				catch (...) { return false; }
				return true;
			}
			std::string part;
			try {
				for (size_t i = 0; i < inputSize - delimiterSize; ++i) {
					const char c = input[i];
					if (c == first) {
						bool mismatch = false;
						for (size_t j = 1; j < delimiterSize; ++j) {
							if (input[i + j] != delimiter[j]) {
								mismatch = true;
								break;
							}
						}
						if (!mismatch) {
							if (!part.empty()) {
								outParts.push_back(std::move(part));
								std::string().swap(part);
							}
							i += delimiterSize - 1;
							continue;
						}
					}
					part.push_back(c);
				}
				if (!part.empty()) {
					outParts.push_back(std::move(part));
				}
			}
			catch (...) {
				return false;
			}
			return true;
		}
		bool contains(const std::string& string, const char key) noexcept {
			for (const char c : string) {
				if (c == key) return true;
			}
			return false;
		}
		bool contains(const std::string& string, const std::string& key) noexcept {
			if (string.empty()) return false;
			if (key.empty()) return false;
			const char first = key[0];
			const size_t stringSize = string.size();
			const size_t keySize = key.size();
			if (stringSize < keySize) return false;
			else if (keySize == 1) return contains(string, first);
			else if (stringSize == keySize) return (string == key);
			for (size_t i = 0; i < stringSize - keySize + 1; ++i) {
				const char c = string[i];
				if (c == first) {
					bool mismatch = false;
					for (size_t j = 1; j < keySize; ++j) {
						if (string[i + j] != key[j]) {
							mismatch = true;
							break;
						}
					}
					if (!mismatch) return true;
				}
			}
			return false;
		}
		void to_lowercase(std::string& string) noexcept {
			for (char& c : string) {
				if (is_uppercase_letter(c)) {
					c = to_lowercase_letter(c);
				}
			}
		}
		std::string to_lowercase(const std::string& input) noexcept {
			std::string output;
			try { output.reserve(input.size()); }
			catch (...) { return output; }
			for (const char c : input) {
				if (is_uppercase_letter(c)) {
					output.push_back(to_lowercase_letter(c));
				}
				else {
					output.push_back(c);
				}
			}
			return output;
		}
		void to_uppercase(std::string& string) noexcept {
			for (char& c : string) {
				if (is_lowercase_letter(c)) {
					c = to_uppercase_letter(c);
				}
			}
		}
		std::string to_uppercase(const std::string& input) noexcept {
			std::string output;
			try { output.reserve(input.size()); }
			catch (...) { return output; }
			for (const char c : input) {
				if (is_lowercase_letter(c)) {
					output.push_back(to_uppercase_letter(c));
				}
				else {
					output.push_back(c);
				}
			}
			return output;
		}
	}
}

// Blacklist/Whitelist Operations
namespace kir {
	namespace str {
		bool add_whitelist(const std::string& whitelist, const uint8_t listId) noexcept {
			lock.lock();
			try {
				if (whitelistMap.find(listId) != whitelistMap.end()) {
					lock.unlock();
					return false;
				}
				whitelistMap.emplace(listId, whitelist);
			}
			catch (...) {
				lock.unlock();
				return false;
			}
			lock.unlock();
			return true;
		}
		bool add_whitelist(std::string&& whitelist, const uint8_t listId) noexcept {
			lock.lock();
			try {
				if (whitelistMap.find(listId) != whitelistMap.end()) {
					lock.unlock();
					return false;
				}
				whitelistMap.emplace(listId, std::move(whitelist));
			}
			catch (...) {
				lock.unlock();
				return false;
			}
			lock.unlock();
			return true;
		}
		bool add_blacklist(const std::string& blacklist, const uint8_t listId) noexcept {
			lock.lock();
			try {
				if (blacklistMap.find(listId) != blacklistMap.end()) {
					lock.unlock();
					return false;
				}
				blacklistMap.emplace(listId, blacklist);
			}
			catch (...) {
				lock.unlock();
				return false;
			}
			lock.unlock();
			return true;
		}
		bool add_blacklist(std::string&& blacklist, const uint8_t listId) noexcept {
			lock.lock();
			try {
				if (blacklistMap.find(listId) != blacklistMap.end()) {
					lock.unlock();
					return false;
				}
				blacklistMap.emplace(listId, std::move(blacklist));
			}
			catch (...) {
				lock.unlock();
				return false;
			}
			lock.unlock();
			return true;
		}
		bool clean_with_whitelist(std::string& string, const uint8_t listId) noexcept {
			if (string.empty()) return false;
			lock.lock();
			std::string cleaned;
			try {
				const auto it = whitelistMap.find(listId);
				if (it == whitelistMap.end()) {
					lock.unlock();
					return false;
				}
				cleaned.reserve(string.size());
				for (char c : string) {
					if (std::find(it->second.begin(), it->second.end(), c) != it->second.end()) {
						cleaned.push_back(c);
					}
				}
				cleaned.shrink_to_fit();
			}
			catch (...) {
				lock.unlock();
				return false;
			}
			lock.unlock();
			string.swap(cleaned);
			return true;
		}
		bool clean_with_blacklist(std::string& string, const uint8_t listId) noexcept {
			if (string.empty()) return false;
			lock.lock();
			std::string cleaned;
			try {
				const auto it = blacklistMap.find(listId);
				if (it == blacklistMap.end()) {
					lock.unlock();
					return false;
				}
				cleaned.reserve(string.size());
				for (char c : string) {
					if (std::find(it->second.begin(), it->second.end(), c) == it->second.end()) {
						cleaned.push_back(c);
					}
				}
				cleaned.shrink_to_fit();
			}
			catch (...) {
				lock.unlock();
				return false;
			}
			lock.unlock();
			string.swap(cleaned);
			return true;
		}
		bool clean_with_preset(std::string& string, const str_preset preset, size_t* outTrimmed) noexcept {
			static const std::string file_preset = " -_.()[]{}`'~";
			if (outTrimmed) *outTrimmed = 0;
			if (string.empty()) return false;
			if (preset == str_preset::NONE) return false;
			std::string cleaned;
			try {
				cleaned.reserve(string.size());
				if (preset == str_preset::NUMERIC) {
					for (char c : string) {
						if (is_digit(c)) {
							cleaned.push_back(c);
						}
					}
				}
				else if (preset == str_preset::ALPHA) {
					for (char c : string) {
						if (is_letter(c)) {
							cleaned.push_back(c);
						}
					}
				}
				else if (preset == str_preset::ALPHANUMERIC) {
					for (char c : string) {
						if (is_digit(c) || is_letter(c)) {
							cleaned.push_back(c);
						}
					}
				}
				else if (preset == str_preset::PRINTABLE) {
					for (char c : string) {
						if (c >= 32 && c <= 126) {
							cleaned.push_back(c);
						}
					}
				}
				else if (preset == str_preset::ONE_LINE) {
					for (char c : string) {
						if (c >= 32) {
							cleaned.push_back(c);
						}
					}
				}
				else if (preset == str_preset::FILE) {
					for (char c : string) {
						if (is_digit(c) ||
							is_letter(c) ||
							std::find(file_preset.begin(), file_preset.end(), c) != file_preset.end()
							) {
							cleaned.push_back(c);
						}
					}
				}
				cleaned.shrink_to_fit();
			}
			catch (...) {
				return false;
			}
			if (outTrimmed) *outTrimmed = string.size() - cleaned.size();
			string.swap(cleaned);
			return true;
		}
	}
}

// Internal Base64
namespace kir {
	namespace str {
		static constexpr char base64_table[65] =
			"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			"abcdefghijklmnopqrstuvwxyz"
			"0123456789+/";
		static constexpr char base64url_table[65] =
			"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			"abcdefghijklmnopqrstuvwxyz"
			"0123456789-_";
		static constexpr int8_t base64_decode_table[256] = {
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
			52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
			-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
			15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
			-1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
			41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
		};
		static constexpr int8_t base64url_decode_table[256] = {
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,
			52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
			-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
			15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
			-1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
			41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
			-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
		};
		static bool internal_valid_base64(const std::string& input, const size_t inputSize, const int8_t(&decodeTable)[256]) noexcept {
			if (inputSize == 0) return false;
			uint8_t pad = 0;
			for (size_t i = 0; i < inputSize; ++i) {
				const uint8_t c = static_cast<uint8_t>(input[i]);
				if (c != static_cast<uint8_t>('=')) {
					if (pad > 0) return false;
					if (decodeTable[c] < 0) return false;
				}
				else {
					if (pad >= 2) return false;
					++pad;
				}
			}
			const size_t dataLen = inputSize - pad;
			if (dataLen % 4 == 1) return false;
			if (pad > 0 && inputSize % 4 != 0) return false;
			if (pad == 1 && dataLen % 4 != 3) return false;
			if (pad == 2 && dataLen % 4 != 2) return false;
			return true;
		}
		static bool internal_base64_encode(std::string& string, const char(&table)[65], const bool usePadding) noexcept {
			std::string output;
			const size_t inputSize = string.size();
			if (inputSize == 0) return false;
			if (inputSize > ((output.max_size() - 2) / 4) * 3) return false;
			try {
				output.reserve(((inputSize + 2) / 3) * 4);
				uint32_t val = 0;
				int32_t bits = -6;
				for (unsigned char c : string) {
					val = (val << 8) + c;
					bits += 8;
					while (bits >= 0) {
						output.push_back(table[(val >> bits) & 0x3F]);
						bits -= 6;
					}
				}
				if (bits > -6) {
					output.push_back(table[((val << 8) >> (bits + 8)) & 0x3F]);
				}
				if (usePadding) {
					while (output.size() % 4) output.push_back('=');
				}
			}
			catch (...) {
				return false;
			}
			string.swap(output);
			return true;
		}
		static bool internal_base64_decode(std::string& string, const char(&encodeTable)[65], const int8_t(&decodeTable)[256]) noexcept {
			const size_t inputSize = string.size();
			if (!internal_valid_base64(string, inputSize, decodeTable)) return false;
			std::string output;
			try {
				output.reserve((inputSize / 4) * 3);
				uint32_t val = 0;
				int32_t bits = -8;
				for (size_t i = 0; i < inputSize; ++i) {
					unsigned char c = string[i];
					if (c == '=') break;
					int8_t decoded = decodeTable[c];
					if (decoded < 0) return false;
					val = (val << 6) | decoded;
					bits += 6;
					if (bits >= 0) {
						output.push_back(static_cast<char>((val >> bits) & 0xFF));
						bits -= 8;
					}
				}
			}
			catch (...) {
				return false;
			}
			string.swap(output);
			return true;
		}
	}
}

// Base64 Operations
namespace kir {
	namespace str {
		bool is_valid_base64(const std::string& input) noexcept {
			return internal_valid_base64(input, input.size(), base64_decode_table);
		}
		bool is_valid_base64url(const std::string& input) noexcept {
			return internal_valid_base64(input, input.size(), base64url_decode_table);
		}
		bool base64_encode(std::string& string) noexcept {
			return internal_base64_encode(string, base64_table, true);
		}
		bool base64url_encode(std::string& string) noexcept {
			return internal_base64_encode(string, base64url_table, false);
		}
		bool base64_decode(std::string& string) noexcept {
			return internal_base64_decode(string, base64_table, base64_decode_table);
		}
		bool base64url_decode(std::string& string) noexcept {
			return internal_base64_decode(string, base64url_table, base64url_decode_table);
		}
	}
}