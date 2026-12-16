#pragma once

#include "MyTypes.h"

#pragma pack(push, 1)

struct MDSHeader
{
	Byte   Signature[16];          // "MEDIA DESCRIPTOR"
	Byte   Version[2];
	UInt16 MediumType;             // 0x10 bit => DVD
	UInt16 SessionCount;
	UInt16 unused1[2];
	UInt16 BCALength;
	UInt32 unused2[2];
	UInt32 BCAOffset;
	UInt32 unused3[6];
	UInt32 DiskStructuresOffset;
	UInt32 unused4[3];
	UInt32 SessionsBlocksOffset;
	UInt32 DpmBlocksOffset;
	UInt32 EncryptionKeyOffset;
};                                 // 92 bytes

struct MDSSessionBlock
{
	Int32  SessionStart;
	Int32  SessionEnd;
	UInt16 SessionNumber;
	Byte   TotalBlockCount;
	Byte   LeadInBlockCount;
	UInt16 FirstTrack;
	UInt16 LastTrack;
	UInt32 unused;
	UInt32 TrackBlocksOffset;
};                                 // 24 bytes

struct MDSTrackBlock
{
	Byte   Mode;
	Byte   SubchannelMode;         // 8 => 96 bytes of subchannel per sector
	Byte   AdrCtl;
	Byte   unused1;
	Byte   TrackNumber;            // > 0x99 => lead-in
	UInt32 unused2;
	Byte   MSF[3];
	UInt32 ExtraOffset;
	UInt16 SectorSize;
	Byte   unused3[18];
	UInt32 StartSector;
	UInt64 StartOffset;
	Byte   Session;
	Byte   unused4[3];
	UInt32 FooterOffset;
	Byte   unused5[24];
};                                 // 80 bytes

struct MDSTrackExtraBlock
{
	UInt32 Pregap;
	UInt32 Length;
};                                 // 8 bytes

struct MDSFooter
{
	UInt32 FilenameOffset;
	UInt32 WidecharFilename;       // 1 => UTF-16 filename
	UInt32 unused1;
	UInt32 unused2;
};                                 // 16 bytes

#pragma pack(pop)

static_assert(sizeof(MDSHeader) == 92, "MDSHeader");
static_assert(sizeof(MDSSessionBlock) == 24, "MDSSessionBlock");
static_assert(sizeof(MDSTrackBlock) == 80, "MDSTrackBlock");
static_assert(sizeof(MDSTrackExtraBlock) == 8, "MDSTrackExtraBlock");
static_assert(sizeof(MDSFooter) == 16, "MDSFooter");

static const Byte k_MdsSignature[16] =
	{ 'M','E','D','I','A',' ','D','E','S','C','R','I','P','T','O','R' };

enum { kMdsModeAudio = 1 };        // (Mode & 7) == 1 -> audio
