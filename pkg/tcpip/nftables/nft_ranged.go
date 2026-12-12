// Copyright 2025 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package nftables

import (
	"bytes"
	"fmt"
	"math"
	"slices"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/marshal/primitive"
	"gvisor.dev/gvisor/pkg/sentry/socket/netlink/nlmsg"
	"gvisor.dev/gvisor/pkg/syserr"
)

// ranged is an operation that checks whether the data in a register is between
// an inclusive range and breaks if the comparison is false.
// Note: ranged operations are not supported for the verdict register.
// Note: named "ranged" because "range" is a reserved keyword in Go.
type ranged struct {
	low     []byte // Data to compare the source register to.
	high    []byte // Data to compare the source register to.
	sregIdx int    // Index of the source register in registerSet.data.
	rop     rngOp  // Range operator.
}

// rngOp is the range operator for a Ranged operation.
// Note: corresponds to enum nft_range_ops from
// include/uapi/linux/netfilter/nf_tables.h and uses the same constants.
type rngOp int

// rngOpStrings is a map of rngOp to its string representation.
var rngOpStrings = map[rngOp]string{
	linux.NFT_RANGE_EQ:  "range ==",
	linux.NFT_RANGE_NEQ: "range !=",
}

// String for rngOp returns string representation of the range operator.
func (rop rngOp) String() string {
	if ropStr, ok := rngOpStrings[rop]; ok {
		return ropStr
	}
	panic(fmt.Sprintf("invalid range operator: %d", int(rop)))
}

// validateRangeOp ensures the range operator is valid.
func validateRangeOp(rop rngOp) *syserr.AnnotatedError {
	switch rop {
	case linux.NFT_RANGE_EQ, linux.NFT_RANGE_NEQ:
		return nil
	default:
		return syserr.NewAnnotatedError(syserr.ErrInvalidArgument, fmt.Sprintf("unknown range operator: %d", int(rop)))
	}
}

// newRanged creates a new ranged operation.
func newRanged(sreg uint32, op int, low, high []byte) (*ranged, *syserr.AnnotatedError) {
	if err := validateDataValue(low, linux.NFT_REG_SIZE); err != nil {
		return nil, err
	}
	if err := validateDataValue(high, linux.NFT_REG_SIZE); err != nil {
		return nil, err
	}
	if len(low) != len(high) {
		return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "upper and lower bounds for ranged operation must be the same length")
	}
	sregIdx, err := parseRegisterLoad(sreg, len(low))
	if err != nil {
		return nil, err
	}
	rop := rngOp(op)
	if err := validateRangeOp(rop); err != nil {
		return nil, err
	}
	return &ranged{sregIdx: sregIdx, rop: rop, low: slices.Clone(low), high: slices.Clone(high)}, nil
}

func (op *ranged) deepCopy() operation {
	opCopy := *op
	opCopy.low = slices.Clone(op.low)
	opCopy.high = slices.Clone(op.high)
	return &opCopy
}

// updateReferences implements operation.updateReferences.
func (op *ranged) updateReferences(table *Table, sourceTable *Table, sourceOp operation) {}

// destroy implements operation.destroy.
func (op *ranged) destroy() {}

// evaluate for Ranged checks whether the source register data is within the
// specified inclusive range and breaks from the rule if comparison is false.
func (op ranged) evaluate(regs *registerSet, evalCtx opEvalCtx) {
	// Gets the data from the source register.
	regBuf := regs.data[op.sregIdx : op.sregIdx+len(op.low)]
	// Compares register data to both lower and upper bounds.

	if (bytes.Compare(regBuf, op.low) >= 0 && bytes.Compare(regBuf, op.high) <= 0) != (op.rop == linux.NFT_RANGE_EQ) {
		// Comparison is false, so break from the rule.
		regs.verdict = Verdict{Code: VC(linux.NFT_BREAK)}
	}
}

func (op ranged) GetExprName() string {
	return OpTypeRanged.String()
}

func (op ranged) Dump() ([]byte, *syserr.AnnotatedError) {
	m := &nlmsg.Message{}
	m.PutAttr(linux.NFTA_RANGE_SREG, formatRegIdxForDump(op.sregIdx))
	m.PutAttr(linux.NFTA_RANGE_OP, nlmsg.PutU32(uint32(op.rop)))
	fromDump, err := dumpDataAttr(op.low)
	if err != nil {
		return nil, err
	}
	m.PutAttr(linux.NFTA_RANGE_FROM_DATA, primitive.AsByteSlice(fromDump))
	toDump, err := dumpDataAttr(op.high)
	if err != nil {
		return nil, err
	}
	m.PutAttr(linux.NFTA_RANGE_TO_DATA, primitive.AsByteSlice(toDump))
	return m.Buffer(), nil
}

// checkCompatibility implements operation.checkCompatibility.
func (op ranged) checkCompatibility(cCtx *opCompatCtx) *syserr.AnnotatedError {
	return nil
}

var rangeAttrPolicy = []NlaPolicy{
	linux.NFTA_RANGE_SREG:      {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](linux.NFT_REG32_15)},
	linux.NFTA_RANGE_OP:        {nlaType: linux.NLA_BE32, validator: AttrMaxValidator[uint32](math.MaxUint8)},
	linux.NFTA_RANGE_FROM_DATA: {nlaType: linux.NLA_NESTED},
	linux.NFTA_RANGE_TO_DATA:   {nlaType: linux.NLA_NESTED},
}

// initRanged parses NFTA_RANGE_* attributes into a ranged operation.
func initRanged(tab *Table, exprInfo ExprInfo) (*ranged, *syserr.AnnotatedError) {
	attrs, err := NfParseWithOpts(exprInfo.ExprData, &NfParseOpts{
		Policy: rangeAttrPolicy,
	})
	if err != nil {
		return nil, err
	}
	// Check required attribute presence before parsing data or validating sreg.
	sreg, sregOk := AttrNetToHost[uint32](linux.NFTA_RANGE_SREG, attrs)
	op, opOk := AttrNetToHost[uint32](linux.NFTA_RANGE_OP, attrs)
	fromRaw, fromOk := attrs[linux.NFTA_RANGE_FROM_DATA]
	toRaw, toOk := attrs[linux.NFTA_RANGE_TO_DATA]
	if !sregOk || !opOk || !fromOk || !toOk {
		return nil, syserr.NewAnnotatedError(syserr.ErrInvalidArgument, "missing required range expression attribute")
	}
	lowBytes, err := parseDataValue(fromRaw, linux.NFT_REG_SIZE)
	if err != nil {
		return nil, err
	}
	highBytes, err := parseDataValue(toRaw, linux.NFT_REG_SIZE)
	if err != nil {
		return nil, err
	}
	return newRanged(sreg, int(op), lowBytes, highBytes)
}
