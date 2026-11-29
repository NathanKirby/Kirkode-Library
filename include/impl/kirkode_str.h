#pragma once
#ifndef KIR_EXCLUDE_STR
#include "kirkode_types.h"

#include <vector>
#include <string>
#include <type_traits> // std::is_integral, std::is_signed
#include <limits> // std::numeric_limits

namespace kir {
	/**
	 * \brief String manipulation and encoding utilities.
	 *
	 * Provides static functions for string filtering, sanitization, validation,
	 * and Base64/Base64URL encoding and decoding.
	 *
	 * Supports reusable whitelist and blacklist definitions that can be
	 * registered with a user-defined ID and applied to strings.
	 *
	 * All functions in this namespace are thread-safe and do not require instantiation.
	 */
	namespace str {
		/**
		 * \brief Defines predefined string cleaning presets.
		 *
		 * Use with kir::str::clean_with_preset().
		 */
		enum class str_preset : uint8_t {
			NONE,
			NUMERIC, // Keep only numbers.
			ALPHA, // Keep only letters.
			ALPHANUMERIC, // Keep only letters and numbers.
			PRINTABLE, // Keep only printable ASCII chars.
			ONE_LINE, // Removes all new lines or blank spaces.
			FILE // Removes all chars not safe for file paths.
		};

		/**
		 * \brief Adds a whitelist to the string cleaning logic with a given ID.
		 *
		 * \param list_id: The ID for the added whitelist.
		 * \param whitelist: The list of chars you want to be whitelisted.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool add_whitelist(const std::string& whitelist, const uint8_t list_id) noexcept;

		/**
		 * \brief Adds a whitelist to the string cleaning logic with a given ID.
		 *
		 * \param list_id: The ID for the added whitelist.
		 * \param whitelist: The list of chars you want to be whitelisted.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool add_whitelist(std::string&& whitelist, const uint8_t list_id) noexcept;

		/**
		 * \brief Adds a blacklist to the string cleaning logic with a given ID.
		 *
		 * \param list_id: The ID for the added blacklist.
		 * \param blacklist: The list of chars you want to be blacklisted.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool add_blacklist(const std::string& blacklist, const uint8_t list_id) noexcept;

		/**
		 * \brief Adds a blacklist to the string cleaning logic with a given ID.
		 *
		 * \param list_id: The ID for the added blacklist.
		 * \param blacklist: The list of chars you want to be blacklisted.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool add_blacklist(std::string&& blacklist, const uint8_t list_id) noexcept;

		/**
		 * \brief Cleans a string by removing every char that doesn't exists in a whitelist.
		 *
		 * \param string: The string to clean.
		 * \param list_id: The ID of the whitelist to clean the string with.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool clean_with_whitelist(std::string& string, const uint8_t list_id) noexcept;

		/**
		 * \brief Cleans a string by removing every char which exists in a blacklist.
		 *
		 * \param string: The string to clean.
		 * \param list_id: The ID of the blacklist to clean the string with.
		 * \return true if successful, false if otherwise.
		 */
		bool clean_with_blacklist(std::string& string, const uint8_t list_id) noexcept;

		/**
		 * \brief Cleans a string using a predefined cleaning preset.
		 *
		 * \param string: The string to clean.
		 * \param preset: The preset to use when cleaning the string.
		 * \param out_trimmed: Optional pointer to store the number of trimmed characters.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool clean_with_preset(std::string& string, const str_preset preset, size_t* out_trimmed = nullptr) noexcept;

		/**
		 * \brief Splits a string in to parts using a string delimiter.
		 * 
		 * \param input: The string to split.
		 * \param delimiter: The string to split the input at.
		 * \param out_pars: The split parts.
		 * 
		 * \return true if successful, false if otherwise.
		 */
		bool split(const std::string& input, const std::string& delimiter, std::vector<std::string>& out_parts) noexcept;

		/**
		 * \brief Splits a string in to parts using a char delimiter.
		 * 
		 * \param input: The string to split.
		 * \param delimiter: The char to split the input at.
		 * \param out_pars: The split parts.
		 * 
		 * \return true if successful, false if otherwise.
		 */
		bool split(const std::string& input, const char delimiter, std::vector<std::string>& out_parts) noexcept;
		
		/**
		 * \brief Checks if a string contains a char.
		 * 
		 * \param string: String to check.
		 * \param key: Char to look for.
		 * 
		 * \return True if key exists in string, else if otherwise.
		 */
		bool contains(const std::string& string, const char key) noexcept;

		/**
		 * \brief Checks if a string contains another string.
		 * 
		 * \param string: String to check.
		 * \param key: String to look for.
		 * 
		 * \return True if key exists in string, else if otherwise.
		 */
		bool contains(const std::string& string, const std::string& key) noexcept;
		
		/**
		 * \brief Changes every uppercase letter char to lowercase.
		 * 
		 * \param string: Input string to edit.
		 */
		void to_lowercase(std::string& string) noexcept;

		/**
		 * \brief Changes every uppercase letter char to lowercase.
		 * 
		 * \param input: The reference string to make a lowercase copy of.
		 * 
		 * \return A copy of 'input' with all chars set to lowercase.
		 */
		[[nodiscard("kir::str::to_lowercase() is pointless without use of its return value.")]]
		std::string to_lowercase(const std::string& input) noexcept;

		/**
		 * \brief Changes every lowercase letter char to uppercase.
		 * 
		 * \param string: Input string to edit.
		 */
		void to_uppercase(std::string& string) noexcept;

		/**
		 * \brief Changes every lowercase letter char to uppercase.
		 * 
		 * \param input: The reference string to make an uppercase copy of.
		 * 
		 * \return A copy of 'input' with all letter chars set to uppercase.
		 */
		[[nodiscard("kir::str::to_uppercase() is pointless without use of its return value.")]]
		std::string to_uppercase(const std::string& input) noexcept;

		/**
		 * \brief Checks if a string is a valid Base64 encoded string.
		 *
		 * \param input: The string to validate.
		 *
		 * \return true if valid, false if otherwise.
		 */
		[[nodiscard("kir::str::is_valid_base64() is pointless without use of its return value.")]]
		bool is_valid_base64(const std::string& input) noexcept;

		/**
		 * \brief Checks if a string is a valid Base64URL encoded string.
		 *
		 * \param input: The string to validate.
		 *
		 * \return true if valid, false if otherwise.
		 */
		[[nodiscard("kir::str::is_valid_base64url() is pointless without use of its return value.")]]
		bool is_valid_base64url(const std::string& input) noexcept;

		/**
		 * \brief Encodes a string using the Base64 encoding scheme.
		 *
		 * \param string: The string to encode.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool base64_encode(std::string& string) noexcept;

		/**
		 * \brief Encodes a string using the Base64URL encoding scheme.
		 *
		 * \param string: The string to encode.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool base64url_encode(std::string& string) noexcept;

		/**
		 * \brief Decodes a Base64 encoded string.
		 *
		 * \param string: The string to decode.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool base64_decode(std::string& string) noexcept;

		/**
		 * \brief Decodes a Base64URL encoded string.
		 *
		 * \param string: The string to decode.
		 *
		 * \return true if successful, false if otherwise.
		 */
		bool base64url_decode(std::string& string) noexcept;

		/**
		 * \brief Checks to see if a string contains only digits.
		 *
		 * \param string: The string to check.
		 * \param allow_leading_sign: Optional parameter that tells if a leading '-' should be allowed in the string.
		 *
		 * \return true if all chars are digits, false if otherwise or input is empty.
		 */
		[[nodiscard("kir::str::is_digits_only() is pointless without use of its return value.")]]
		bool is_digits_only(const std::string& string, bool allow_leading_sign = false) noexcept;

		/**
		 * \brief Checks to see if a string contains only digits.
		 *
		 * \param string: The string to check.
		 *
		 * \return true if all chars are letters, false if otherwise or input is empty.
		 */
		[[nodiscard("kir::str::is_letters_only() is pointless without use of its return value.")]]
		bool is_letters_only(const std::string& string) noexcept;

		/**
		 * \brief Checks whether a character is a decimal digit ('0'–'9').
		 *
		 * \param c: The character to test.
		 *
		 * \return true if the character is a digit, false otherwise.
		 */
		[[nodiscard("kir::str::is_digit() is pointless without use of its return value.")]]
		bool is_digit(const char c) noexcept;

		/**
		 * \brief Checks whether a character is an uppercase ASCII letter ('A'–'Z').
		 *
		 * \param c: The character to test.
		 *
		 * \return true if the character is an uppercase letter, false otherwise.
		 */
		[[nodiscard("kir::str::is_uppercase_letter() is pointless without use of its return value.")]]
		bool is_uppercase_letter(const char c) noexcept;

		/**
		 * \brief Checks whether a character is a lowercase ASCII letter ('a'–'z').
		 *
		 * \param c: The character to test.
		 *
		 * \return true if the character is a lowercase letter, false otherwise.
		 */
		[[nodiscard("kir::str::is_lowercase_letter() is pointless without use of its return value.")]]
		bool is_lowercase_letter(const char c) noexcept;

		/**
		 * \brief Checks whether a character is an ASCII letter (uppercase or lowercase).
		 *
		 * \param c: The character to test.
		 *
		 * \return true if the character is a letter, false otherwise.
		 */
		[[nodiscard("kir::str::is_letter() is pointless without use of its return value.")]]
		bool is_letter(const char c) noexcept;

		/**
		 * \brief Converts a character to its uppercase equivalent if it is a lowercase letter.
		 *
		 * Non-letter characters are returned unchanged.
		 *
		 * \param c: The character to convert.
		 *
		 * \return The uppercase version of the character, or the original character if it is not a lowercase letter.
		 */
		[[nodiscard("kir::str::to_uppercase_letter() is pointless without use of its return value.")]]
		char to_uppercase_letter(const char c) noexcept;

		/**
		 * \brief Converts a character to its lowercase equivalent if it is an uppercase letter.
		 *
		 * Non-letter characters are returned unchanged.
		 *
		 * \param c: The character to convert.
		 *
		 * \return The lowercase version of the character, or the original character if it is not an uppercase letter.
		 */
		[[nodiscard("kir::str::to_lowercase_letter() is pointless without use of its return value.")]]
		char to_lowercase_letter(const char c) noexcept;

		/**
		 * \brief Converts an integral value to a string.
		 *
		 * \note Enum and boolean types are accepted and propertly handled by this function.
		 * 
		 * \tparam int_type: Integral type to convert from.
		 *
		 * \param in: The integral value to convert from.
		 * \param out: Output string for converted value.
		 *
		 * \return true if successfully converted integral value to string, false if otherwise.
		 */
		template <typename int_type>
		bool int_to_str(const int_type in, std::string& out) noexcept;

		/**
		 * \brief Converts a char array into an integral value.
		 *
		 * \tparam int_type: Integral type to convert to.
		 *
		 * \param in: The char array to convert.
		 * \param out: Output integral variable for converted value.
		 *
		 * \return true if successfully converted char array to integral value, false if otherwise.
		 */
		template <typename int_type>
		bool to_int(const char* in, int_type& out) noexcept;

		/**
		 * \brief Converts a string into an integral value.
		 *
		 * \tparam int_type: Integral type to convert to.
		 *
		 * \param in: The string to convert.
		 * \param out: Output integral variable for converted value.
		 *
		 * \return true if successfully converted string to integral value, false if otherwise.
		 */
		template <typename int_type>
		bool to_int(const std::string& in, int_type& out) noexcept;

		/**
		 * \brief Converts a char into an integral value.
		 *
		 * \tparam int_type: Integral type to convert to.
		 *
		 * \param in: The char to convert.
		 * \param out: Output integral variable for converted value.
		 *
		 * \return true if successfully converted char to integral value, false if otherwise.
		 */
		template <typename int_type>
		bool to_int(const char in, int_type& out) noexcept;
	}
}

namespace kir {
	namespace str {
		namespace _internal {
			template <typename int_type>
			bool internal_convert_to_str(const int_type in, std::string& out, std::false_type) noexcept {
				const bool is_negative = in < int_type{};
				uint8_t digit_count = 0; {
					using uint_type = typename std::make_unsigned<int_type>::type;
					uint_type abs_value = is_negative
						? static_cast<uint_type>(0) - static_cast<uint_type>(in)
						: static_cast<uint_type>(in);
					do {
						++digit_count;
						abs_value /= 10;
					} while (abs_value != 0);
				}
				const size_t outSize = static_cast<size_t>(digit_count) + (is_negative ? 1u : 0u);
				try { out.resize(outSize); }
				catch (...) { return false; }
				using uint_type = typename std::make_unsigned<int_type>::type;
				uint_type abs_value = is_negative
					? static_cast<uint_type>(0) - static_cast<uint_type>(in)
					: static_cast<uint_type>(in);
				size_t pos = outSize;
				for (uint8_t i = 0; i < digit_count; ++i) {
					--pos;
					out[pos] = static_cast<char>((abs_value % 10) + '0');
					abs_value /= 10;
				}
				if (is_negative) out[0] = '-';
				return true;
			}
			template <typename enum_type>
			bool internal_convert_to_str(const enum_type in, std::string& out, std::true_type) noexcept {
				using underlying_type = typename std::underlying_type<enum_type>::type;
				return internal_convert_to_str<underlying_type>(static_cast<underlying_type>(in), out, std::false_type{});
			}
			template <typename int_type>
			bool internal_to_int(const char* in, int_type& out, std::true_type) noexcept {
				const bool sign_found = in[0] == '-';
				if (sign_found) ++in;
				uint8_t digit_count = 0;
				for (; digit_count < 20; ++digit_count) {
					const char c = in[digit_count];
					if (c == '\0') break;
					if (!is_digit(c)) {
						std::cout << static_cast<uint32_t>(in[digit_count]) << std::endl;
						return false;
					}
				}
				if (digit_count == 0) return false;
				using uint_type = typename std::make_unsigned<int_type>::type;
				const uint_type max_value = sign_found ? (std::numeric_limits<int_type>::min)() * -1 : (std::numeric_limits<int_type>::max)();
				for (uint8_t i = 0; i < digit_count; ++i) {
					uint_type value = static_cast<uint_type>(in[i]) - 48;
					if (value == 0) continue;
					for (uint8_t f = digit_count - i; f > 1; --f) {
						value *= 10;
					}
					if (max_value - out < value) return false;
					out += value;
				}
				if (sign_found) out *= -1;
				return true;
			}
			template <typename int_type>
			bool internal_to_int(const char* in, int_type& out, std::false_type) noexcept {
				uint8_t digit_count = 0;
				for (; digit_count < 20; ++digit_count) {
					const char c = in[digit_count];
					if (c == '\0') break;
					if (!is_digit(c)) return false;
				}
				if (digit_count == 0) return false;
				const int_type max_value = (std::numeric_limits<int_type>::max)();
				for (uint8_t i = 0; i < digit_count; ++i) {
					int_type value = static_cast<int_type>(in[i]) - 48;
					if (value == 0) continue;
					for (uint8_t f = digit_count - i; f > 1; --f) {
						value *= 10;
					}
					if (max_value - out < value) return false;
					out += value;
				}
				return true;
			}
		}
	}
}

namespace kir {
	namespace str {
		template <typename int_type>
		bool int_to_str(const int_type in, std::string& out) noexcept {
			static_assert(
				std::is_integral<int_type>::value || std::is_enum<int_type>::value, 
				"kir::str::int_to_str() only supports integral and enum type!"
			);
			return _internal::internal_convert_to_str(in, out, std::is_enum<int_type>{});
		}
		template <typename int_type>
		bool to_int(const char* in, int_type& out) noexcept {
			static_assert(std::is_integral<int_type>::value, "kir::str::to_int() only supports integral types!");
			out = int_type{};
			if (!in || in[0] == '\0') return false;
			return _internal::internal_to_int(in, out, std::is_signed<int_type>{});
		}
		template <typename int_type>
		bool to_int(const std::string& in, int_type& out) noexcept {
			static_assert(std::is_integral<int_type>::value, "kir::str::to_int() only supports integral types!");
			out = int_type{};
			if (in.empty()) return false;
			return _internal::internal_to_int(in.c_str(), out, std::is_signed<int_type>{});
		}
		template <typename int_type>
		bool to_int(const char in, int_type& out) noexcept {
			static_assert(std::is_integral<int_type>::value, "kir::str::to_int() only supports integral types!");
			if (is_digit(in)) {
			out = static_cast<int_type>(static_cast<uint8_t>(in) - 48);
			return true;
		}
		return false;
		}
	}
}
#endif // KIR_EXCLUDE_STR