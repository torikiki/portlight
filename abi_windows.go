package main

import "unsafe"

// Reject builds with mismatched native layouts at compile time.
var (
	_ [24]byte   = [unsafe.Sizeof(variant{})]byte{}
	_ [112]byte  = [unsafe.Sizeof(shellInfo{})]byte{}
	_ [152]byte  = [unsafe.Sizeof(fileBox{})]byte{}
	_ [976]byte  = [unsafe.Sizeof(notifyData{})]byte{}
	_ [1352]byte = [unsafe.Sizeof(ifRow{})]byte{}
	_ [1208]byte = [unsafe.Offsetof(ifRow{}.In)]byte{}
	_ [1280]byte = [unsafe.Offsetof(ifRow{}.Out)]byte{}
)
