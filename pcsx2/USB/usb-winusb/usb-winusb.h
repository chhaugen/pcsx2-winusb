// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-2.0+

#pragma once

#include "USB/deviceproxy.h"

namespace usb_winusb
{
	class WinUSBDevice final : public DeviceProxy
	{
	public:
		const char* Name() const override;
		const char* TypeName() const override;
		const char* IconName() const override;
		std::span<const SettingInfo> Settings(u32 subtype) const override;
		USBDevice* CreateDevice(SettingsInterface& si, u32 port, u32 subtype) const override;
		bool Freeze(USBDevice* dev, StateWrapper& sw) const override;
	};

	/// Returns the option list (device path, display name) of connected WinUSB-bound devices.
	std::vector<std::pair<std::string, std::string>> GetDeviceList();
} // namespace usb_winusb
