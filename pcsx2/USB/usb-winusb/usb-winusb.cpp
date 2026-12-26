// SPDX-FileCopyrightText: 2002-2026 PCSX2 Dev Team
// SPDX-License-Identifier: GPL-2.0+

// WinUSB-backed USB passthrough for Windows. Requires the target device's driver
// to be replaced with WinUSB (e.g. with Zadig); HidUsb cannot be shared.

#include "common/RedtapeWindows.h"
#include <initguid.h>
#include <setupapi.h>
#include <winusb.h>

// GUID_DEVINTERFACE_USB_DEVICE {A5DCBF10-6530-11D2-901F-00C04FB951ED}
DEFINE_GUID(GUID_DEVINTERFACE_USB_DEVICE, 0xA5DCBF10L, 0x6530, 0x11D2, 0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED);

// QEMU's USB headers define the same constants with different spellings than
// the Windows USB headers, so undef the Windows versions before including them.
#undef USB_REQUEST_GET_STATUS
#undef USB_REQUEST_CLEAR_FEATURE
#undef USB_REQUEST_SET_FEATURE
#undef USB_REQUEST_SET_ADDRESS
#undef USB_REQUEST_GET_DESCRIPTOR
#undef USB_REQUEST_SET_DESCRIPTOR
#undef USB_REQUEST_GET_CONFIGURATION
#undef USB_REQUEST_SET_CONFIGURATION
#undef USB_REQUEST_GET_INTERFACE
#undef USB_REQUEST_SET_INTERFACE
#undef USB_REQUEST_SYNC_FRAME
#undef USB_DEVICE_DESCRIPTOR_TYPE
#undef USB_CONFIGURATION_DESCRIPTOR_TYPE
#undef USB_STRING_DESCRIPTOR_TYPE
#undef USB_INTERFACE_DESCRIPTOR_TYPE
#undef USB_ENDPOINT_DESCRIPTOR_TYPE
#undef USB_DEVICE_QUALIFIER_DESCRIPTOR_TYPE
#undef USB_INTERFACE_POWER_DESCRIPTOR_TYPE
#undef USB_FEATURE_ENDPOINT_STALL
#undef USB_FEATURE_REMOTE_WAKEUP
#undef USB_GETSTATUS_SELF_POWERED
#undef USB_CONFIG_POWERED_MASK
#undef USB_CONFIG_BUS_POWERED
#undef USB_CONFIG_SELF_POWERED
#undef USB_CONFIG_REMOTE_WAKEUP
#undef USB_ENDPOINT_DIRECTION_MASK
#undef USB_ENDPOINT_TYPE_MASK
#undef USB_ENDPOINT_TYPE_CONTROL
#undef USB_ENDPOINT_TYPE_ISOCHRONOUS
#undef USB_ENDPOINT_TYPE_BULK
#undef USB_ENDPOINT_TYPE_INTERRUPT

#include "Host.h"
#include "IconsPromptFont.h"
#include "StateWrapper.h"
#include "USB/USB.h"
#include "USB/deviceproxy.h"
#include "USB/usb-winusb/usb-winusb.h"
#include "USB/qemu-usb/USBinternal.h"
#include "USB/qemu-usb/desc.h"
#include "common/Console.h"
#include "common/StringUtil.h"
#include "fmt/format.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <vector>

namespace usb_winusb
{
	static constexpr const char* DEFAULT_DEVICE_ID = "";
	static constexpr DWORD IO_TIMEOUT_MS = 100;
	static constexpr size_t MAX_QUEUED_PACKETS = 64;
	static constexpr const char* const EMPTY_STRINGS[256] = {};

	struct PhysicalDeviceInfo
	{
		std::string path;
		std::string description;
		u16 vid = 0;
		u16 pid = 0;
	};

	struct InPipe
	{
		bool active = false;
		u8 address = 0;
		u8 interface_number = 0;
		u32 max_packet_size = 0;

		std::mutex mutex;
		std::deque<std::vector<u8>> packets;
	};

	struct OutPipe
	{
		bool active = false;
		u8 address = 0;
		u8 interface_number = 0;
		u32 max_packet_size = 0;
	};

	struct WinUSBState
	{
		~WinUSBState();

		USBDevice dev{};
		USBDesc desc{};
		USBDescDevice desc_dev{};

		u32 port = 0;
		std::string device_path;

		HANDLE file = INVALID_HANDLE_VALUE;
		WINUSB_INTERFACE_HANDLE primary_iface = nullptr;
		std::array<WINUSB_INTERFACE_HANDLE, USB_MAX_INTERFACES> iface_handles = {};

		// USBDescOther::data points into config_desc. Keep both descriptor
		// buffers alive and unchanged for the lifetime of the QEMU device.
		std::vector<u8> device_desc;
		std::vector<u8> config_desc;

		std::array<InPipe, USB_MAX_ENDPOINTS> in_pipes;
		std::array<OutPipe, USB_MAX_ENDPOINTS> out_pipes;

		// QEMU indexes interfaces by contiguous emulated interface numbers.
		// Keep the physical numbers separately for WinUSB control requests.
		std::array<u8, USB_MAX_INTERFACES> physical_interfaces = {};

		HANDLE stop_event = nullptr;
		HANDLE poll_thread = nullptr;

		WINUSB_INTERFACE_HANDLE GetInterfaceHandle(u8 ifnum) const
		{
			if (ifnum < USB_MAX_INTERFACES)
				return iface_handles[ifnum];
			return nullptr;
		}

		WINUSB_INTERFACE_HANDLE GetControlHandle(u8 bmRequestType, int index, USHORT& physical_index) const
		{
			physical_index = static_cast<USHORT>(index);
			const u8 recipient = bmRequestType & USB_RECIP_MASK;
			if (recipient == USB_RECIP_DEVICE || recipient == USB_RECIP_OTHER)
				return primary_iface;

			if (recipient == USB_RECIP_INTERFACE)
			{
				// wIndex is the emulated interface number in the guest request.
				// WinUSB expects the physical interface number instead.
				if (index < 0 || index >= USB_MAX_INTERFACES || (index & ~0xff) != 0)
					return nullptr;
				const u8 emulated_index = static_cast<u8>(index);
				WINUSB_INTERFACE_HANDLE handle = GetInterfaceHandle(emulated_index);
				if (!handle)
					return nullptr;
				physical_index = physical_interfaces[emulated_index];
				return handle;
			}

			if (recipient == USB_RECIP_ENDPOINT)
			{
				// The endpoint recipient's wIndex contains the complete endpoint
				// address, including its direction.
				if (index < 0 || index > 0xff)
					return nullptr;
				const u8 address = static_cast<u8>(index);
				for (const InPipe& pipe : in_pipes)
				{
					if (pipe.active && pipe.address == address)
					{
						physical_index = physical_interfaces[pipe.interface_number];
						return GetInterfaceHandle(pipe.interface_number);
					}
				}
				for (const OutPipe& pipe : out_pipes)
				{
					if (pipe.active && pipe.address == address)
					{
						physical_index = physical_interfaces[pipe.interface_number];
						return GetInterfaceHandle(pipe.interface_number);
					}
				}
			}

			return nullptr;
		}

		void ClearInputQueues()
		{
			for (InPipe& pipe : in_pipes)
			{
				std::lock_guard lock(pipe.mutex);
				pipe.packets.clear();
			}
		}
	};

	static bool ParseVidPid(const std::wstring& path, u16& vid, u16& pid)
	{
		vid = pid = 0;
		const std::string lower = StringUtil::WideStringToUTF8String(path);
		const size_t vpos = lower.find("vid_");
		const size_t ppos = lower.find("pid_");
		if (vpos == std::string::npos || ppos == std::string::npos || vpos + 8 > lower.size() || ppos + 8 > lower.size())
			return false;

		u32 v = 0, p = 0;
		if (std::sscanf(lower.c_str() + vpos + 4, "%4x", &v) != 1 ||
			std::sscanf(lower.c_str() + ppos + 4, "%4x", &p) != 1)
			return false;

		vid = static_cast<u16>(v);
		pid = static_cast<u16>(p);
		return true;
	}

	static std::wstring GetDeviceRegistryString(HDEVINFO set, const SP_DEVINFO_DATA& devinfo, DWORD property)
	{
		DWORD size = 0;
		if (SetupDiGetDeviceRegistryPropertyW(set, const_cast<SP_DEVINFO_DATA*>(&devinfo), property, nullptr, nullptr, 0, &size))
			return {};

		std::vector<wchar_t> buf(size / sizeof(wchar_t) + 1);
		if (!SetupDiGetDeviceRegistryPropertyW(set, const_cast<SP_DEVINFO_DATA*>(&devinfo), property, nullptr,
											  reinterpret_cast<PBYTE>(buf.data()), size, nullptr))
			return {};

		return std::wstring(buf.data());
	}

	static std::vector<PhysicalDeviceInfo> EnumeratePhysicalDevices()
	{
		std::vector<PhysicalDeviceInfo> ret;

		const GUID guid = GUID_DEVINTERFACE_USB_DEVICE;
		const HDEVINFO set = SetupDiGetClassDevsW(&guid, nullptr, nullptr, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
		if (set == INVALID_HANDLE_VALUE)
			return ret;

		SP_DEVICE_INTERFACE_DATA iface_data{};
		iface_data.cbSize = sizeof(iface_data);
		for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, nullptr, &guid, i, &iface_data); ++i)
		{
			DWORD required = 0;
			SetupDiGetDeviceInterfaceDetailW(set, &iface_data, nullptr, 0, &required, nullptr);
			if (required == 0)
				continue;

			std::vector<u8> detail_buf(required);
			auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(detail_buf.data());
			detail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);

			SP_DEVINFO_DATA devinfo{};
			devinfo.cbSize = sizeof(devinfo);
			if (!SetupDiGetDeviceInterfaceDetailW(set, &iface_data, detail, required, nullptr, &devinfo))
				continue;

			const std::wstring path(detail->DevicePath);
			u16 vid = 0, pid = 0;
			if (!ParseVidPid(path, vid, pid))
				continue;

			// Only list devices which are actually bound to WinUSB.
			const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
											FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
											FILE_FLAG_OVERLAPPED, nullptr);
			if (file == INVALID_HANDLE_VALUE)
				continue;

			WINUSB_INTERFACE_HANDLE handle = nullptr;
			const bool winusb_bound = WinUsb_Initialize(file, &handle) != FALSE;
			if (winusb_bound)
				WinUsb_Free(handle);
			CloseHandle(file);
			if (!winusb_bound)
				continue;

			PhysicalDeviceInfo info;
			info.path = StringUtil::WideStringToUTF8String(path);
			info.description = StringUtil::WideStringToUTF8String(GetDeviceRegistryString(set, devinfo, SPDRP_DEVICEDESC));
			info.vid = vid;
			info.pid = pid;
			ret.push_back(std::move(info));
		}

		SetupDiDestroyDeviceInfoList(set);
		return ret;
	}

	std::vector<std::pair<std::string, std::string>> GetDeviceList()
	{
		std::vector<std::pair<std::string, std::string>> ret;
		ret.emplace_back(std::string(), TRANSLATE_NOOP("USB", "Automatic (first WinUSB device)"));
		for (const PhysicalDeviceInfo& info : EnumeratePhysicalDevices())
		{
			std::string display = fmt::format("{:04X}:{:04X}", info.vid, info.pid);
			if (!info.description.empty())
				fmt::format_to(std::back_inserter(display), " - {}", info.description);
			ret.emplace_back(info.path, std::move(display));
		}
		return ret;
	}

	static bool MatchesConfig(const PhysicalDeviceInfo& info, const std::string& config)
	{
		if (config.empty())
			return false;

		if (config[0] == '\\')
			return StringUtil::compareNoCase(info.path, config);

		// Accept a plain VID:PID (e.g. "054C:1000") to select by hardware ID.
		u32 vid = 0, pid = 0;
		if (std::sscanf(config.c_str(), "%4x:%4x", &vid, &pid) == 2)
			return info.vid == vid && info.pid == pid;

		return false;
	}

	// Drain an overlapped operation before its OVERLAPPED, buffer, event, or
	// interface handle goes out of scope. WinUSB normally completes a blocking
	// get immediately after cancellation; retry if it reports that it is still
	// incomplete rather than releasing storage under a live operation.
	static bool DrainOverlapped(HANDLE file, WINUSB_INTERFACE_HANDLE iface, OVERLAPPED& ov, ULONG& transferred)
	{
		for (;;)
		{
			if (WinUsb_GetOverlappedResult(iface, &ov, &transferred, TRUE))
				return true;

			const DWORD error = GetLastError();
			if (error != ERROR_IO_INCOMPLETE)
				return false;
			CancelIoEx(file, &ov);
			Sleep(1);
		}
	}

	static bool DoOverlappedWinUSB(HANDLE file, WINUSB_INTERFACE_HANDLE iface, BOOL started, OVERLAPPED& ov, ULONG& transferred)
	{
		if (started)
			return true;

		if (GetLastError() != ERROR_IO_PENDING)
			return false;

		const DWORD wait_result = WaitForSingleObject(ov.hEvent, IO_TIMEOUT_MS);
		if (wait_result == WAIT_OBJECT_0 &&
			WinUsb_GetOverlappedResult(iface, &ov, &transferred, FALSE))
			return true;

		// A timeout, wait failure, or completion race must not leave an
		// overlapped operation referencing this function's stack frame.
		CancelIoEx(file, &ov);
		return DrainOverlapped(file, iface, ov, transferred);
	}

	static bool DoControlTransfer(WinUSBState* s, WINUSB_INTERFACE_HANDLE iface,
								 const WINUSB_SETUP_PACKET& setup, u8* data, ULONG length, ULONG& transferred)
	{
		OVERLAPPED ov{};
		ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!ov.hEvent)
			return false;

		transferred = 0;
		const BOOL started = WinUsb_ControlTransfer(iface, setup, data, length, &transferred, &ov);
		const bool ok = DoOverlappedWinUSB(s->file, iface, started, ov, transferred);
		CloseHandle(ov.hEvent);
		return ok;
	}

	static bool DoWritePipe(WinUSBState* s, WINUSB_INTERFACE_HANDLE iface,
							u8 address, const u8* data, ULONG length, ULONG& written)
	{
		OVERLAPPED ov{};
		ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!ov.hEvent)
			return false;

		written = 0;
		const BOOL started = WinUsb_WritePipe(iface, address, const_cast<u8*>(data), length, &written, &ov);
		const bool ok = DoOverlappedWinUSB(s->file, iface, started, ov, written);
		CloseHandle(ov.hEvent);
		return ok;
	}

	static bool PacketQueueFull(InPipe& pipe)
	{
		std::lock_guard lock(pipe.mutex);
		return pipe.packets.size() >= MAX_QUEUED_PACKETS;
	}

	static bool PushPacket(InPipe& pipe, const u8* data, u32 length)
	{
		std::lock_guard lock(pipe.mutex);
		if (pipe.packets.size() >= MAX_QUEUED_PACKETS)
			return false;
		if (length == 0)
			pipe.packets.emplace_back();
		else
			pipe.packets.emplace_back(data, data + length);
		return true;
	}

	enum class PopPacketResult
	{
		Empty,
		Ok,
		TooLarge,
	};

	static PopPacketResult PopPacket(InPipe& pipe, u8* dest, u32 max_length, u32& length)
	{
		length = 0;
		std::lock_guard lock(pipe.mutex);
		if (pipe.packets.empty())
			return PopPacketResult::Empty;

		const std::vector<u8>& front = pipe.packets.front();
		if (front.empty())
		{
			// A zero-length packet is different from an empty queue.
			pipe.packets.pop_front();
			return PopPacketResult::Ok;
		}
		if (max_length == 0 || !dest || front.size() > max_length)
		{
			// Do not truncate a USB packet or write past the OHCI buffer. Leave
			// it queued and report the error rather than silently losing data.
			return PopPacketResult::TooLarge;
		}

		length = static_cast<u32>(front.size());
		std::memcpy(dest, front.data(), length);
		pipe.packets.pop_front();
		return PopPacketResult::Ok;
	}

	struct PollPipe
	{
		u8 ep = 0;
		u8 index = 0;
		WINUSB_INTERFACE_HANDLE iface = nullptr;
		HANDLE event = nullptr;
		OVERLAPPED ov{};
		std::vector<u8> buffer;
		bool armed = false;
		bool failed = false;
		bool error_reported = false;
	};

	enum class ArmReadResult
	{
		Pending,
		Retry,
		Failed,
	};

	static bool IsFatalReadError(DWORD error)
	{
		return error == ERROR_DEVICE_NOT_CONNECTED || error == ERROR_FILE_NOT_FOUND ||
			   error == ERROR_INVALID_HANDLE || error == ERROR_ACCESS_DENIED;
	}

	static ArmReadResult HandleReadError(PollPipe& pp, u8 ep, DWORD error)
	{
		if (!pp.error_reported)
		{
			Console.Warning("(WinUSB) Read failed on EP %02X (error %u)%s", ep, error,
							IsFatalReadError(error) ? ", stopping polling" : ", retrying");
			pp.error_reported = true;
		}
		return IsFatalReadError(error) ? ArmReadResult::Failed : ArmReadResult::Retry;
	}

	static ArmReadResult ArmRead(WinUSBState* s, PollPipe& pp)
	{
		pp.armed = false;
		if (WaitForSingleObject(s->stop_event, 0) == WAIT_OBJECT_0)
			return ArmReadResult::Failed;
		if (PacketQueueFull(s->in_pipes[pp.index]))
			return ArmReadResult::Retry;

		std::memset(&pp.ov, 0, sizeof(pp.ov));
		pp.ov.hEvent = pp.event;
		if (!ResetEvent(pp.event))
			return ArmReadResult::Failed;

		ULONG transferred = 0;
		const BOOL started = WinUsb_ReadPipe(pp.iface, pp.ep, pp.buffer.data(),
											 static_cast<ULONG>(pp.buffer.size()), &transferred, &pp.ov);
		if (started)
		{
			if (transferred > pp.buffer.size())
				return ArmReadResult::Failed;
			if (!PushPacket(s->in_pipes[pp.index], pp.buffer.data(), transferred))
				return ArmReadResult::Failed;
			pp.error_reported = false;
			// Return to the wait loop instead of continuously issuing synchronous
			// reads, which could starve the stop event or another endpoint.
			return ArmReadResult::Retry;
		}

		const DWORD error = GetLastError();
		if (error == ERROR_IO_PENDING)
		{
			pp.armed = true;
			return ArmReadResult::Pending;
		}
		if (WaitForSingleObject(s->stop_event, 0) == WAIT_OBJECT_0)
			return ArmReadResult::Failed;
		return HandleReadError(pp, pp.ep, error);
	}

	static DWORD WINAPI PollThread(LPVOID parameter)
	{
		WinUSBState* s = static_cast<WinUSBState*>(parameter);
		std::vector<PollPipe> pipes;
		for (u32 i = 0; i < USB_MAX_ENDPOINTS; ++i)
		{
			const InPipe& p = s->in_pipes[i];
			if (!p.active)
				continue;

			PollPipe pp;
			pp.ep = p.address;
			pp.index = static_cast<u8>(i);
			pp.iface = s->GetInterfaceHandle(p.interface_number);
			if (!pp.iface || p.max_packet_size == 0)
			{
				Console.Error("(WinUSB) Invalid IN endpoint %02X configuration.", p.address);
				continue;
			}

			pp.event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
			if (!pp.event)
			{
				Console.Error("(WinUSB) Failed to create read event for endpoint %02X (error %u).", p.address, GetLastError());
				continue;
			}
			// A full-speed packet must not be truncated by requesting a larger
			// transfer than the endpoint's advertised maximum packet size.
			pp.buffer.resize(p.max_packet_size);
			pipes.push_back(std::move(pp));
		}

		for (;;)
		{
			if (WaitForSingleObject(s->stop_event, 0) == WAIT_OBJECT_0)
				break;

			bool any_pending = false;
			std::vector<HANDLE> waits;
			std::vector<size_t> wait_to_pipe;
			waits.push_back(s->stop_event);
			for (size_t i = 0; i < pipes.size(); ++i)
			{
				PollPipe& pp = pipes[i];
				if (pp.failed)
					continue;

				if (!pp.armed)
				{
					const ArmReadResult result = ArmRead(s, pp);
					if (result == ArmReadResult::Failed)
					{
						pp.failed = true;
						continue;
					}
					if (result != ArmReadResult::Pending)
						continue;
				}

				any_pending = true;
				waits.push_back(pp.event);
				wait_to_pipe.push_back(i);
			}

			if (!any_pending)
			{
				const bool any_active = std::any_of(pipes.begin(), pipes.end(), [](const PollPipe& pp) { return !pp.failed; });
				if (!any_active)
					break;

				// Synchronous completions, full queues, and retryable errors must
				// not cause a busy loop or prevent teardown.
				WaitForSingleObject(s->stop_event, 1);
				continue;
			}

			const DWORD result = WaitForMultipleObjects(static_cast<DWORD>(waits.size()), waits.data(), FALSE, 100);
			if (result == WAIT_OBJECT_0)
				break; // stop requested
			if (result == WAIT_TIMEOUT)
				continue;
			if (result == WAIT_FAILED)
			{
				Console.Warning("(WinUSB) Polling wait failed (error %u).", GetLastError());
				break;
			}

			if (result > WAIT_OBJECT_0)
			{
				const size_t wait_index = static_cast<size_t>(result - WAIT_OBJECT_0 - 1);
				if (wait_index >= wait_to_pipe.size())
					continue;

				PollPipe& pp = pipes[wait_to_pipe[wait_index]];
				ULONG transferred = 0;
				const BOOL completed = WinUsb_GetOverlappedResult(pp.iface, &pp.ov, &transferred, FALSE);
				if (!completed)
				{
					const DWORD error = GetLastError();
					if (error == ERROR_IO_INCOMPLETE)
						continue; // the operation is still outstanding
					pp.armed = false;
					if (WaitForSingleObject(s->stop_event, 0) != WAIT_OBJECT_0)
					{
						if (HandleReadError(pp, pp.ep, error) == ArmReadResult::Failed)
							pp.failed = true;
					}
					continue;
				}

				pp.armed = false;
				if (transferred > pp.buffer.size() ||
					!PushPacket(s->in_pipes[pp.index], pp.buffer.data(), transferred))
				{
					Console.Error("(WinUSB) Invalid completed read on EP %02X.", pp.ep);
					pp.failed = true;
					continue;
				}
				pp.error_reported = false;
			}
		}

		// Cancel only this thread's reads. CancelIoEx(file, nullptr) would also
		// cancel control and output transfers owned by the emulator thread.
		for (PollPipe& pp : pipes)
		{
			if (pp.armed)
			{
				CancelIoEx(s->file, &pp.ov);
				ULONG transferred = 0;
				DrainOverlapped(s->file, pp.iface, pp.ov, transferred);
				pp.armed = false;
			}
			if (pp.event)
				CloseHandle(pp.event);
		}
		return 0;
	}

	static void winusb_handle_control(USBDevice* dev, USBPacket* p, int request, int value, int index, int length, u8* data)
	{
		WinUSBState* s = USB_CONTAINER_OF(dev, WinUSBState, dev);
		const u8 bmRequestType = static_cast<u8>(request >> 8);
		const u8 bRequest = static_cast<u8>(request & 0xff);
		const u8 type = bmRequestType & USB_TYPE_MASK;

		const u8 recipient = bmRequestType & USB_RECIP_MASK;
		const u8 descriptor_type = static_cast<u8>(value >> 8);

		// Keep QEMU's emulated device state in sync only for requests which
		// QEMU actually implements. Other standard requests (notably endpoint
		// feature requests) must be forwarded to the physical device.
		const bool local_device_request = recipient == USB_RECIP_DEVICE &&
			(bRequest == USB_REQ_SET_ADDRESS || bRequest == USB_REQ_GET_CONFIGURATION ||
			 bRequest == USB_REQ_SET_CONFIGURATION || bRequest == USB_REQ_GET_STATUS ||
			 bRequest == USB_REQ_CLEAR_FEATURE || bRequest == USB_REQ_SET_FEATURE ||
			 (bRequest == USB_REQ_GET_DESCRIPTOR &&
			  (descriptor_type == USB_DT_DEVICE || descriptor_type == USB_DT_CONFIG)));
		const bool local_interface_request = recipient == USB_RECIP_INTERFACE &&
			(bRequest == USB_REQ_GET_INTERFACE || bRequest == USB_REQ_SET_INTERFACE);
		const bool local_standard = type == USB_TYPE_STANDARD &&
			(local_device_request || local_interface_request);

		if (local_standard)
		{
			// QEMU's generic configuration helper accepts unknown values. The
			// passthrough exposes exactly one configuration, so reject anything
			// else instead of leaving stale endpoint state behind.
			if (recipient == USB_RECIP_DEVICE && bRequest == USB_REQ_SET_CONFIGURATION && value != 0 &&
				(s->desc_dev.confs.size() != 1 || s->desc_dev.confs[0].bConfigurationValue != value))
			{
				p->status = USB_RET_STALL;
				return;
			}

			const int ret = usb_desc_handle_control(dev, p, request, value, index, length, data);
			if (ret >= 0 && recipient == USB_RECIP_DEVICE && bRequest == USB_REQ_SET_CONFIGURATION && value == 0)
				usb_ep_init(dev);
			p->status = (ret >= 0) ? USB_RET_SUCCESS : USB_RET_STALL;
			return;
		}

		if (length < 0 || length > 4096)
		{
			p->status = USB_RET_STALL;
			return;
		}

		// String descriptors are cached by WinUSB; read them via its dedicated API.
		// Fetch into a full-sized buffer because WinUsb_GetDescriptor may refuse
		// a short output buffer instead of returning a truncated descriptor.
		if (type == USB_TYPE_STANDARD && recipient == USB_RECIP_DEVICE &&
			bRequest == USB_REQ_GET_DESCRIPTOR && descriptor_type == USB_DT_STRING)
		{
			std::array<u8, 256> string_desc{};
			ULONG transferred = 0;
			if (!WinUsb_GetDescriptor(s->primary_iface, USB_STRING_DESCRIPTOR_TYPE,
									  static_cast<UCHAR>(value & 0xff), static_cast<USHORT>(index),
									  string_desc.data(), static_cast<ULONG>(string_desc.size()), &transferred) ||
				transferred > string_desc.size())
			{
				p->status = USB_RET_STALL;
				return;
			}

			const size_t copy_length = std::min(static_cast<size_t>(length), static_cast<size_t>(transferred));
			if (copy_length > 0)
				std::memcpy(data, string_desc.data(), copy_length);
			p->actual_length = static_cast<int>(copy_length);
			return;
		}

		USHORT physical_index = 0;
		const WINUSB_INTERFACE_HANDLE iface = s->GetControlHandle(bmRequestType, index, physical_index);
		if (!iface)
		{
			p->status = USB_RET_STALL;
			return;
		}

		WINUSB_SETUP_PACKET setup = {};
		setup.RequestType = bmRequestType;
		setup.Request = bRequest;
		setup.Value = static_cast<USHORT>(value);
		setup.Index = physical_index;
		setup.Length = static_cast<USHORT>(length);

		ULONG transferred = 0;
		if (!DoControlTransfer(s, iface, setup, data, static_cast<ULONG>(length), transferred) ||
			transferred > static_cast<ULONG>(length))
		{
			p->status = USB_RET_STALL;
			return;
		}

		p->actual_length = (bmRequestType & USB_DIR_IN) ? static_cast<int>(transferred) : 0;
	}

	static void winusb_handle_data(USBDevice* dev, USBPacket* p)
	{
		WinUSBState* s = USB_CONTAINER_OF(dev, WinUSBState, dev);
		p->actual_length = 0;
		if (p->ep->nr < 1 || p->ep->nr > USB_MAX_ENDPOINTS)
		{
			p->status = USB_RET_STALL;
			return;
		}

		const u32 idx = p->ep->nr - 1;
		if (p->pid == USB_TOKEN_IN)
		{
			const InPipe& pipe = s->in_pipes[idx];
			if (!pipe.active)
			{
				p->status = USB_RET_STALL;
				return;
			}

			u32 len = 0;
			const PopPacketResult result = PopPacket(s->in_pipes[idx], p->buffer_ptr, p->buffer_size, len);
			if (result == PopPacketResult::Ok)
				p->actual_length = static_cast<int>(len);
			else if (result == PopPacketResult::TooLarge)
				p->status = USB_RET_BABBLE;
			else
				p->status = USB_RET_NAK;
		}
		else if (p->pid == USB_TOKEN_OUT)
		{
			const OutPipe& pipe = s->out_pipes[idx];
			if (!pipe.active)
			{
				p->status = USB_RET_STALL;
				return;
			}

			ULONG written = 0;
			const WINUSB_INTERFACE_HANDLE iface = s->GetInterfaceHandle(pipe.interface_number);
			if (!iface)
			{
				p->status = USB_RET_STALL;
				return;
			}
			if (!DoWritePipe(s, iface, pipe.address, p->buffer_ptr, static_cast<ULONG>(p->buffer_size), written) ||
				written > p->buffer_size)
			{
				p->status = USB_RET_STALL;
				return;
			}

			p->actual_length = static_cast<int>(written);
		}
		else
		{
			p->status = USB_RET_STALL;
		}
	}

	static void CloseWinUSB(WinUSBState* s)
	{
		if (s->stop_event)
			SetEvent(s->stop_event);
		if (s->poll_thread)
		{
			WaitForSingleObject(s->poll_thread, INFINITE);
			CloseHandle(s->poll_thread);
			s->poll_thread = nullptr;
		}
		if (s->stop_event)
		{
			CloseHandle(s->stop_event);
			s->stop_event = nullptr;
		}

		for (WINUSB_INTERFACE_HANDLE& handle : s->iface_handles)
		{
			if (handle && handle != s->primary_iface)
				WinUsb_Free(handle);
			handle = nullptr;
		}
		if (s->primary_iface)
		{
			WinUsb_Free(s->primary_iface);
			s->primary_iface = nullptr;
		}
		if (s->file != INVALID_HANDLE_VALUE)
		{
			CloseHandle(s->file);
			s->file = INVALID_HANDLE_VALUE;
		}
	}

	WinUSBState::~WinUSBState()
	{
		CloseWinUSB(this);
	}

	static void winusb_unrealize(USBDevice* dev)
	{
		WinUSBState* s = USB_CONTAINER_OF(dev, WinUSBState, dev);
		delete s;
	}

	static void winusb_handle_reset(USBDevice* dev)
	{
		WinUSBState* s = USB_CONTAINER_OF(dev, WinUSBState, dev);
		s->ClearInputQueues();
		// Do not reset the physical Windows device. Reset only QEMU's view so
		// the guest can enumerate it again without stale endpoint state.
		usb_desc_set_config(dev, 0);
		usb_ep_init(dev);
	}

	static void winusb_handle_attach(USBDevice* dev)
	{
		WinUSBState* s = USB_CONTAINER_OF(dev, WinUSBState, dev);
		usb_desc_attach(dev);
		usb_ep_init(dev);
		s->ClearInputQueues();
	}

	static bool ParseDeviceDescriptor(WinUSBState* s, const USB_DEVICE_DESCRIPTOR& raw)
	{
		if (raw.bLength != sizeof(USB_DEVICE_DESCRIPTOR) ||
			raw.bDescriptorType != USB_DEVICE_DESCRIPTOR_TYPE || raw.bNumConfigurations != 1)
			return false;

		s->desc.id.idVendor = raw.idVendor;
		s->desc.id.idProduct = raw.idProduct;
		s->desc.id.bcdDevice = raw.bcdDevice;
		s->desc.id.iManufacturer = raw.iManufacturer;
		s->desc.id.iProduct = raw.iProduct;
		s->desc.id.iSerialNumber = raw.iSerialNumber;

		s->desc_dev.bcdUSB = (raw.bcdUSB < 0x0200) ? raw.bcdUSB : 0x0110;
		s->desc_dev.bDeviceClass = raw.bDeviceClass;
		s->desc_dev.bDeviceSubClass = raw.bDeviceSubClass;
		s->desc_dev.bDeviceProtocol = raw.bDeviceProtocol;
		switch (raw.bMaxPacketSize0)
		{
			case 8:
			case 16:
			case 32:
			case 64:
				s->desc_dev.bMaxPacketSize0 = raw.bMaxPacketSize0;
				break;
			default:
				s->desc_dev.bMaxPacketSize0 = 64;
				break;
		}
		s->desc_dev.bNumConfigurations = 1;
		return true;
	}

	// Parse and validate the configuration ourselves instead of passing
	// untrusted descriptor lengths to QEMU's more general parser. The supported
	// subset is one configuration, alternate setting zero, and full-speed bulk
	// or interrupt endpoints. Unsupported layouts are rejected cleanly.
	static bool ParseConfigurationDescriptor(WinUSBState* s, const std::vector<u8>& data)
	{
		if (data.size() < 9 || data.size() > 1024 || data[0] != 9 || data[1] != USB_DT_CONFIG)
			return false;

		const u16 total_length = static_cast<u16>(data[2] | (data[3] << 8));
		const u8 expected_interfaces = data[4];
		if (total_length != data.size() || expected_interfaces == 0 || expected_interfaces > USB_MAX_INTERFACES ||
			data[5] == 0)
			return false;

		USBDescConfig conf{};
		conf.bNumInterfaces = expected_interfaces;
		conf.bConfigurationValue = data[5];
		conf.iConfiguration = data[6];
		conf.bmAttributes = data[7];
		conf.bMaxPower = data[8];

		std::array<bool, 256> interfaces_seen = {};
		std::array<bool, USB_MAX_ENDPOINTS * 2> endpoints_seen = {};
		s->physical_interfaces.fill(0);

		size_t pos = 9;
		size_t current_index = static_cast<size_t>(-1);
		size_t current_endpoint_count = 0;
		bool current_seen_endpoint = false;
		const size_t invalid_index = static_cast<size_t>(-1);

		while (pos < data.size())
		{
			if (data.size() - pos < 2)
				return false;
			const u8 length = data[pos];
			const u8 type = data[pos + 1];
			if (length < 2 || length > data.size() - pos)
				return false;

			switch (type)
			{
				case USB_DT_INTERFACE:
				{
					if (length != 9 || data[pos + 3] != 0 || conf.ifs.size() >= expected_interfaces)
						return false;
					if (current_index != invalid_index &&
						current_endpoint_count != conf.ifs[current_index].bNumEndpoints)
						return false;

					const u8 physical_ifnum = data[pos + 2];
					if (interfaces_seen[physical_ifnum])
						return false;
					interfaces_seen[physical_ifnum] = true;

					conf.ifs.emplace_back();
					current_index = conf.ifs.size() - 1;
					current_endpoint_count = 0;
					current_seen_endpoint = false;

					USBDescIface& iface = conf.ifs.back();
					iface.bInterfaceNumber = static_cast<u8>(current_index);
					iface.bAlternateSetting = 0;
					iface.bNumEndpoints = data[pos + 4];
					iface.bInterfaceClass = data[pos + 5];
					iface.bInterfaceSubClass = data[pos + 6];
					iface.bInterfaceProtocol = data[pos + 7];
					iface.iInterface = data[pos + 8];
					s->physical_interfaces[current_index] = physical_ifnum;
					break;
				}
				case USB_DT_HID:
				case USB_DT_CS_INTERFACE:
				{
					// QEMU serializes these descriptors before endpoints. Reject
					// class-specific endpoint descriptors, whose required order
					// cannot be represented by that serializer.
					if (current_index == invalid_index || current_seen_endpoint ||
						(type == USB_DT_HID && length != 9))
						return false;
					conf.ifs[current_index].descs.push_back({length, data.data() + pos});
					break;
				}
				case USB_DT_ENDPOINT:
				{
					if (length != 7 || current_index == invalid_index)
						return false;

					USBDescEndpoint ep{};
					ep.bEndpointAddress = data[pos + 2];
					ep.bmAttributes = data[pos + 3];
					ep.wMaxPacketSize = static_cast<u16>(data[pos + 4] | (data[pos + 5] << 8));
					ep.bInterval = data[pos + 6];

					const u8 address = ep.bEndpointAddress;
					const u8 num = address & 0x0f;
					const u8 xfer = ep.bmAttributes & 0x03;
					const u16 raw_mps = ep.wMaxPacketSize & 0x7ff;
					if ((address & 0x70) != 0 || num == 0 || num > USB_MAX_ENDPOINTS ||
						(xfer != USB_ENDPOINT_XFER_BULK && xfer != USB_ENDPOINT_XFER_INT) ||
						(ep.wMaxPacketSize & 0xf800) != 0 || raw_mps == 0 || raw_mps > 64)
						return false;

					const u32 endpoint_index = ((address & USB_DIR_IN) ? USB_MAX_ENDPOINTS : 0) + num - 1;
					if (endpoints_seen[endpoint_index])
						return false;
					endpoints_seen[endpoint_index] = true;

					conf.ifs[current_index].eps.push_back(ep);
					++current_endpoint_count;
					current_seen_endpoint = true;
					break;
				}
				default:
					// This includes interface association, endpoint companion,
					// class-specific endpoint, and unknown descriptors.
					return false;
			}
			pos += length;
		}

		if (pos != data.size() || conf.ifs.size() != expected_interfaces || current_index == invalid_index ||
			current_endpoint_count != conf.ifs[current_index].bNumEndpoints)
			return false;

		for (USBDescIface& iface : conf.ifs)
			iface.bNumEndpoints = static_cast<u8>(iface.eps.size());

		s->desc_dev.confs.clear();
		s->desc_dev.confs.push_back(std::move(conf));
		s->desc_dev.bNumConfigurations = 1;
		return true;
	}

	static bool MapInterfaceHandles(WinUSBState* s)
	{
		if (s->desc_dev.confs.size() != 1)
			return false;
		const USBDescConfig& conf = s->desc_dev.confs[0];
		const auto find_emulated_interface = [s, &conf](u8 physical_ifnum) -> int {
			for (u32 i = 0; i < conf.ifs.size(); ++i)
			{
				if (s->physical_interfaces[i] == physical_ifnum)
					return static_cast<int>(i);
			}
			return -1;
		};

		USB_INTERFACE_DESCRIPTOR primary_desc{};
		if (!WinUsb_QueryInterfaceSettings(s->primary_iface, 0, &primary_desc) || primary_desc.bAlternateSetting != 0)
		{
			Console.Error("(WinUSB) Failed to query primary interface (error %u)", GetLastError());
			return false;
		}
		const int primary_index = find_emulated_interface(primary_desc.bInterfaceNumber);
		if (primary_index < 0)
		{
			Console.Error("(WinUSB) Primary interface %u is not in the parsed configuration", primary_desc.bInterfaceNumber);
			return false;
		}
		s->iface_handles[primary_index] = s->primary_iface;

		for (u32 assoc = 0; assoc < USB_MAX_INTERFACES; ++assoc)
		{
			WINUSB_INTERFACE_HANDLE assoc_iface = nullptr;
			if (!WinUsb_GetAssociatedInterface(s->primary_iface, static_cast<UCHAR>(assoc), &assoc_iface))
			{
				const DWORD error = GetLastError();
				if (error == ERROR_NO_MORE_ITEMS)
					break;
				Console.Error("(WinUSB) Failed to enumerate associated interface %u (error %u)", assoc, error);
				return false;
			}
			if (assoc_iface == s->primary_iface)
				continue;

			USB_INTERFACE_DESCRIPTOR assoc_desc{};
			if (!WinUsb_QueryInterfaceSettings(assoc_iface, 0, &assoc_desc) || assoc_desc.bAlternateSetting != 0)
			{
				Console.Error("(WinUSB) Failed to query associated interface %u (error %u)", assoc, GetLastError());
				WinUsb_Free(assoc_iface);
				return false;
			}

			const int index = find_emulated_interface(assoc_desc.bInterfaceNumber);
			if (index < 0)
			{
				// It belongs to a configuration or alternate setting which is
				// not exposed by this passthrough device.
				WinUsb_Free(assoc_iface);
				continue;
			}
			if (s->iface_handles[index])
			{
				WinUsb_Free(assoc_iface);
				Console.Error("(WinUSB) Duplicate handle for interface %u", index);
				return false;
			}
			s->iface_handles[index] = assoc_iface;
		}

		for (u32 i = 0; i < conf.ifs.size(); ++i)
		{
			if (!s->iface_handles[i])
			{
				Console.Error("(WinUSB) Missing WinUSB handle for interface %u (physical %u)",
							  i, s->physical_interfaces[i]);
				return false;
			}
		}
		return true;
	}

	static bool OpenAndConfigure(WinUSBState* s, const std::string& device_path)
	{
		s->device_path = device_path;
		const std::wstring wpath = StringUtil::UTF8StringToWideString(device_path);
		s->file = CreateFileW(wpath.c_str(), GENERIC_READ | GENERIC_WRITE,
							  FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
							  FILE_FLAG_OVERLAPPED, nullptr);
		if (s->file == INVALID_HANDLE_VALUE)
		{
			Console.Error("(WinUSB) Failed to open %s (error %u)", device_path.c_str(), GetLastError());
			return false;
		}

		if (!WinUsb_Initialize(s->file, &s->primary_iface))
		{
			Console.Error("(WinUSB) WinUsb_Initialize failed for %s (error %u). Is WinUSB installed via Zadig?",
						  device_path.c_str(), GetLastError());
			return false;
		}

		USB_DEVICE_DESCRIPTOR raw_dev{};
		ULONG len = 0;
		if (!WinUsb_GetDescriptor(s->primary_iface, USB_DEVICE_DESCRIPTOR_TYPE, 0, 0,
								  reinterpret_cast<PUCHAR>(&raw_dev), sizeof(raw_dev), &len) ||
			len != sizeof(raw_dev))
		{
			Console.Error("(WinUSB) Failed to read device descriptor (error %u)", GetLastError());
			return false;
		}
		s->device_desc.assign(reinterpret_cast<const u8*>(&raw_dev), reinterpret_cast<const u8*>(&raw_dev) + len);
		if (!ParseDeviceDescriptor(s, raw_dev))
		{
			Console.Error("(WinUSB) Unsupported device descriptor");
			return false;
		}

		// WinUsb_GetDescriptor copies nothing if the buffer is too small, so pass
		// a generously sized buffer and use the actual transfer length.
		std::array<u8, 4096> raw_cfg{};
		if (!WinUsb_GetDescriptor(s->primary_iface, USB_CONFIGURATION_DESCRIPTOR_TYPE, 0, 0,
								  raw_cfg.data(), static_cast<ULONG>(raw_cfg.size()), &len) ||
			len < sizeof(USB_CONFIGURATION_DESCRIPTOR) || len > raw_cfg.size())
		{
			Console.Error("(WinUSB) Failed to read configuration descriptor (error %u)", GetLastError());
			return false;
		}

		s->config_desc.assign(raw_cfg.begin(), raw_cfg.begin() + len);
		if (!ParseConfigurationDescriptor(s, s->config_desc))
		{
			Console.Error("(WinUSB) Unsupported or malformed configuration descriptor (%u bytes)", len);
			return false;
		}
		if (!MapInterfaceHandles(s))
			return false;

		for (const USBDescConfig& conf : s->desc_dev.confs)
		{
			for (const USBDescIface& iface : conf.ifs)
			{
				if (!s->iface_handles[iface.bInterfaceNumber])
				{
					Console.Error("(WinUSB) Interface %u has no WinUSB handle", iface.bInterfaceNumber);
					return false;
				}

				for (const USBDescEndpoint& ep : iface.eps)
				{
					const u32 epnum = ep.bEndpointAddress & 0x0f;
					if (ep.bEndpointAddress & USB_DIR_IN)
					{
						InPipe& pipe = s->in_pipes[epnum - 1];
						pipe.active = true;
						pipe.address = ep.bEndpointAddress;
						pipe.interface_number = iface.bInterfaceNumber;
						pipe.max_packet_size = ep.wMaxPacketSize;
					}
					else
					{
						OutPipe& pipe = s->out_pipes[epnum - 1];
						pipe.active = true;
						pipe.address = ep.bEndpointAddress;
						pipe.interface_number = iface.bInterfaceNumber;
						pipe.max_packet_size = ep.wMaxPacketSize;
					}
				}
			}
		}

		return true;
	}

	const char* WinUSBDevice::Name() const
	{
		return TRANSLATE_NOOP("USB", "WinUSB Passthrough");
	}

	const char* WinUSBDevice::TypeName() const
	{
		return "WinUSBPassthrough";
	}

	const char* WinUSBDevice::IconName() const
	{
		return ICON_PF_USB;
	}

	std::span<const SettingInfo> WinUSBDevice::Settings(u32 subtype) const
	{
		static constexpr const SettingInfo info[] = {
			{SettingInfo::Type::StringList, "device_id", TRANSLATE_NOOP("USB", "Physical Device"),
				TRANSLATE_NOOP("USB", "Selects a physical USB device bound to WinUSB (e.g. via Zadig). "
									  "A VID:PID string such as 054C:1000 can also be specified manually."),
				DEFAULT_DEVICE_ID, nullptr, nullptr, nullptr, nullptr, nullptr, &GetDeviceList},
		};
		return info;
	}

	bool WinUSBDevice::Freeze(USBDevice* dev, StateWrapper& sw) const
	{
		// The emulated configuration is saved by USB.cpp. Physical input reports
		// are not restorable, so discard queued reports when loading a state.
		if (sw.IsReading())
		{
			WinUSBState* s = USB_CONTAINER_OF(dev, WinUSBState, dev);
			const int configuration = dev->configuration;
			if (configuration != 0 &&
				(s->desc_dev.confs.size() != 1 || s->desc_dev.confs[0].bConfigurationValue != configuration))
			{
				Console.Error("(WinUSB) Cannot restore an unknown USB configuration %d", configuration);
				return false;
			}
			for (u32 i = 0; i < USB_MAX_INTERFACES; ++i)
			{
				if (dev->altsetting[i] != 0)
				{
					Console.Error("(WinUSB) Cannot restore unsupported alternate setting %d on interface %u",
								  dev->altsetting[i], i);
					return false;
				}
			}
			s->ClearInputQueues();
		}
		return true;
	}

	USBDevice* WinUSBDevice::CreateDevice(SettingsInterface& si, u32 port, u32 subtype) const
	{
		const std::string config = USB::GetConfigString(si, port, TypeName(), "device_id", DEFAULT_DEVICE_ID);
		const std::vector<PhysicalDeviceInfo> devices = EnumeratePhysicalDevices();
		const PhysicalDeviceInfo* selected = nullptr;
		for (const PhysicalDeviceInfo& info : devices)
		{
			if (MatchesConfig(info, config))
			{
				selected = &info;
				break;
			}
		}

		if (config.empty() && !devices.empty())
			selected = &devices.front();

		if (!selected)
		{
			Console.Error("(WinUSB) No WinUSB-bound physical USB device matching '%s' found. "
						  "Bind the device's driver to WinUSB using Zadig first.", config.c_str());
			return nullptr;
		}

		std::unique_ptr<WinUSBState> s(new WinUSBState());
		s->port = port;
		s->desc.full = &s->desc_dev;
		s->desc.str = EMPTY_STRINGS;
		if (!OpenAndConfigure(s.get(), selected->path))
			return nullptr;

		s->dev.speed = USB_SPEED_FULL;
		s->dev.klass.handle_attach = winusb_handle_attach;
		s->dev.klass.handle_reset = winusb_handle_reset;
		s->dev.klass.handle_control = winusb_handle_control;
		s->dev.klass.handle_data = winusb_handle_data;
		s->dev.klass.unrealize = winusb_unrealize;
		s->dev.klass.usb_desc = &s->desc;

		usb_desc_init(&s->dev);
		usb_ep_init(&s->dev);

		s->stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!s->stop_event)
		{
			Console.Error("(WinUSB) Failed to create stop event (error %u)", GetLastError());
			return nullptr;
		}
		s->poll_thread = CreateThread(nullptr, 0, PollThread, s.get(), 0, nullptr);
		if (!s->poll_thread)
		{
			Console.Error("(WinUSB) Failed to start polling thread (error %u)", GetLastError());
			return nullptr;
		}

		Console.WriteLn("(WinUSB) Passthrough active: %04X:%04X (%s)", selected->vid, selected->pid, selected->description.c_str());
		return &s.release()->dev;
	}
} // namespace usb_winusb
