// A DNP3 master with Secure Authentication version 5, built on opendnp3 2.1.0-RC5.
//
// Run by interop/opendnp3-sav5/check.py against this library's outstation. It is
// a thin driver over opendnp3's own master: the challenge replies, the session
// key changes and the MACs are opendnp3's, so they are an independent reading of
// IEEE 1815-2012 clause 7.
//
// Usage: master HOST PORT UPDATE_KEY_HEX KEY_CHANGE_SECONDS
// Commands on standard input, one a line:
//   crob INDEX     direct operate, latch on
//   sbo INDEX      select then operate, latch on
//   stats          read group 121 (all objects); values print as SecurityStat lines
//   wait SECONDS   do nothing for a while
//   quit
// Each command result prints a line beginning RESULT.
//
// Copyright 2026 DER Security Corp. Licensed under the Apache License, Version 2.0.

#include <asiodnp3/ConsoleLogger.h>
#include <asiodnp3/DNP3Manager.h>
#include <asiodnp3/PrintingSOEHandler.h>
#include <asiopal/UTCTimeSource.h>
#include <opendnp3/LogLevels.h>
#include <opendnp3/app/ControlRelayOutputBlock.h>
#include <osslcrypto/CryptoProvider.h>

#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace openpal;
using namespace asiopal;
using namespace asiodnp3;
using namespace opendnp3;
using namespace secauth;

class Application final : public IMasterApplicationSA
{
	UTCTimestamp Now() override
	{
		return UTCTimeSource::Instance().Now();
	}

	void OnTaskComplete(const TaskInfo& info) override
	{
		std::cout << "TASK " << MasterTaskTypeToString(info.type) << " "
		          << TaskCompletionToString(info.result) << std::endl;
	}

	void PersistNewUpdateKey(const std::string&, opendnp3::User, const UpdateKey&) override {}
};

static std::vector<uint8_t> FromHex(const std::string& hex)
{
	std::vector<uint8_t> out;
	for (size_t i = 0; i + 1 < hex.size(); i += 2)
	{
		out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
	}
	return out;
}

static CommandCallbackT Report(const std::string& op)
{
	return [op](const ICommandTaskResult& result)
	{
		std::cout << "RESULT " << op << " " << TaskCompletionToString(result.summary);
		result.ForeachItem([](const CommandPointResult& point)
		{
			std::cout << " " << point.index << ":" << CommandPointStateToString(point.state)
			          << ":" << CommandStatusToString(point.status);
		});
		std::cout << std::endl;
	};
}

int main(int argc, char* argv[])
{
	if (argc != 5)
	{
		std::cerr << "usage: master HOST PORT UPDATE_KEY_HEX KEY_CHANGE_SECONDS" << std::endl;
		return 2;
	}
	const std::string host = argv[1];
	const auto port = static_cast<uint16_t>(std::stoi(argv[2]));
	const auto key = FromHex(argv[3]);
	const auto keyChangeSeconds = std::stoi(argv[4]);

	Application application;
	osslcrypto::CryptoProvider crypto;
	DNP3Manager manager(1, &crypto);
	manager.AddLogSubscriber(ConsoleLogger::Instance());

	auto channel = manager.AddTCPClient(
	    "client", levels::NORMAL | levels::ALL_APP_COMMS, ChannelRetry::Default(), host, "0.0.0.0", port);

	MasterAuthStackConfig config;
	config.master.responseTimeout = TimeDuration::Seconds(4);
	config.master.disableUnsolOnStartup = true;
	config.link.LocalAddr = 1;
	config.link.RemoteAddr = 1024;
	config.auth.sessionChangeInterval = TimeDuration::Seconds(keyChangeSeconds);
	config.auth.sessionKeyTimeout = TimeDuration::Seconds(keyChangeSeconds * 2);

	auto master = channel->AddMasterSA("master", PrintingSOEHandler::Instance(), application, config);
	master->AddUser(User::Default(), UpdateKey(RSlice(key.data(), static_cast<uint32_t>(key.size()))));
	master->Enable();
	std::cout << "READY" << std::endl;

	std::string command;
	while (std::cin >> command)
	{
		if (command == "quit")
		{
			break;
		}
		if (command == "wait")
		{
			int seconds = 0;
			std::cin >> seconds;
			std::this_thread::sleep_for(std::chrono::seconds(seconds));
			std::cout << "RESULT wait done" << std::endl;
		}
		else if (command == "crob" || command == "sbo")
		{
			int index = 0;
			std::cin >> index;
			ControlRelayOutputBlock crob(ControlCode::LATCH_ON);
			if (command == "crob")
			{
				master->DirectOperate(crob, static_cast<uint16_t>(index), Report(command));
			}
			else
			{
				master->SelectAndOperate(crob, static_cast<uint16_t>(index), Report(command));
			}
		}
		else if (command == "stats")
		{
			master->ScanAllObjects(GroupVariationID(121, 0));
			std::this_thread::sleep_for(std::chrono::seconds(2));
			std::cout << "RESULT stats done" << std::endl;
		}
		else
		{
			std::cout << "RESULT unknown " << command << std::endl;
		}
	}
	return 0;
}
