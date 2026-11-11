// PatchIntegrity.cpp : Defines the PatchIntegrity class, which updates the game's code checksums after the proxy patches code.
#include "../../Framework.h"
#include "PatchIntegrity.hpp"
#include "PatchSSL.hpp"
#include "../../util.h"

extern std::vector<PatternByte> ParsePattern(const std::string& pattern_str);
extern std::byte* FindPattern(std::byte* start_address, size_t search_length, const std::vector<PatternByte>& pattern);

// Tiberium Wars sums its code in 64 KB blocks at start and checks one block per logic frame. After a mismatch
// it adds 0.0001 to every damage, so a client patched after start desyncs from a client that is not.
// mov edi, sums; mov edx, start; ...; add edx, 0x10000; add edi, 4; cmp edx, end
static const char* CHECKSUM_LOOP =
	"BF ?? ?? ?? ?? BA ?? ?? ?? ?? 8B CA 33 C0 BE 00 40 00 00 03 01 83 C1 04 4E 75 F8 89 07 81 C2 00 00 01 00 83 C7 04 81 FA";
static const DWORD BLOCK_SIZE = 0x10000;

BOOL PatchIntegrity::Rebase() const
{
	BOOST_LOG_NAMED_SCOPE("IntegrityPatch")

	HMODULE module = GetModuleHandle(nullptr);
	std::byte* loop = FindPattern(reinterpret_cast<std::byte*>(module), GetModuleSize(module), ParsePattern(CHECKSUM_LOOP));
	if (loop == nullptr) {
		BOOST_LOG_TRIVIAL(info) << "No code checksum table in this game, nothing to update.";
		return TRUE;
	}

	DWORD* sums = *reinterpret_cast<DWORD**>(loop + 1);
	DWORD start = *reinterpret_cast<DWORD*>(loop + 6);
	DWORD end = *reinterpret_cast<DWORD*>(loop + 40);
	if (start >= end || (end - start) % BLOCK_SIZE != 0) {
		BOOST_LOG_TRIVIAL(error) << "Unexpected code checksum range 0x" << std::hex << start << "-0x" << end;
		return FALSE;
	}

	int changed = 0;
	int empty = 0;
	int blocks = 0;
	for (DWORD block = start; block < end; block += BLOCK_SIZE, ++blocks) {
		const DWORD* words = reinterpret_cast<const DWORD*>(block);
		DWORD sum = 0;
		for (DWORD i = 0; i < BLOCK_SIZE / 4; ++i)
			sum += words[i];
		if (sums[blocks] == 0)
			++empty;
		if (sums[blocks] != sum) {
			sums[blocks] = sum;
			++changed;
		}
	}

	if (empty == blocks) {
		BOOST_LOG_TRIVIAL(info) << "The game has not summed its code yet, so its sums will include the patches.";
	}
	else {
		BOOST_LOG_TRIVIAL(info) << "Updated " << std::dec << changed << " of " << blocks
			<< " code checksums that the game took before the patches.";
	}
	return TRUE;
}
