/* Copyright 2026 The gVisor Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Puts the code and the read-only data of a staticpie_blob into the .blob
 * section, with staticpie_relocate first. The other sections are metadata
 * that the linker makes for -pie. //tools/staticpie/genasm checks that the
 * code does not use them.
 */
PHDRS
{
	text PT_LOAD FLAGS(5);
	data PT_LOAD FLAGS(6);
	dynamic PT_DYNAMIC FLAGS(6);
}

SECTIONS
{
	.blob 0x0 : {
		KEEP(*(.text.staticpie_entry))
		*(.text*)
		*(.rodata*)
	} :text
	.dynsym : { *(.dynsym) } :text
	.dynstr : { *(.dynstr) } :text
	.gnu.hash : { *(.gnu.hash) } :text
	.hash : { *(.hash) } :text
	.got : { *(.got) } :data
	.got.plt : { *(.got.plt) } :data
	.dynamic : { *(.dynamic) } :data :dynamic
	/DISCARD/ : {
		*(.comment) *(.note*) *(.eh_frame*)
	}
}
