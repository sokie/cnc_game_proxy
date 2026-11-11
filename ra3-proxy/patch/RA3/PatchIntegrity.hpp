// PatchIntegrity.hpp : Defines the PatchIntegrity class, which updates the game's code checksums after the proxy patches code.
#pragma once
#include "../../Framework.h"

class PatchIntegrity
{
public:
	static PatchIntegrity& GetInstance()
	{
		static PatchIntegrity* instance;

		if (instance == nullptr)
			instance = new PatchIntegrity();

		return *instance;
	}

	// Re-sums every checked code block into the game's checksum table. Call it after the last code patch.
	BOOL Rebase() const;
};
