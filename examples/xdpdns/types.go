package main

// The kernel side answers from two maps that userland fills.
//
// answers has a complete reply for every question the zones have records
// for, keyed by the question as it is in a packet.
//
// nodes has every name that exists, and is searched for the closest one at
// or above the name asked for. It holds what to say about that name when
// the type asked for is not in answers, and what to say about names below
// it that do not exist.

const (
	// MaxQuestion is the size of the longest question: a name of 255
	// bytes in the DNS wire format, a type and a class.
	MaxQuestion = 255 + 4

	// MaxMessage is the largest DNS message the kernel sends to a client
	// that did not say it can take more (with EDNS).
	MaxMessage = 512

	// MaxData is the most that can follow the shortest question in such
	// a message, MaxSmall the room for one of the replies of a Node.
	MaxData  = MaxMessage - 12 - 5
	MaxSmall = 244

	// Pass, as the length of a reply, says that userland must answer.
	Pass = 0xffff

	// UDPSize is the largest reply this server says it can take or send
	// with EDNS, the size recommended for avoiding fragmentation.
	UDPSize = 1232
)

// Where the kernel found a reply, as an index into its counters.
const (
	Exact = iota // in answers: records the zones have
	Self         // in nodes: the name exists, without records of that type
	Below        // in nodes: the reply for names below one that exists
	Wild         // in answers, through a wildcard
)

// Question is the question section of a query as it is on the wire, with
// the name in lower case, padded with zeros.
type Question [MaxQuestion]byte

// Answer is a complete reply to one question.
type Answer struct {
	Head [10]byte      // the DNS header after the id: flags and the four counts
	Len  uint16        // number of bytes used in Data, or Pass
	Data [MaxData]byte // everything that follows the question
}

// NodeKey is the key of the nodes map, a longest-prefix-match trie: a name
// in wire format, in lower case and with its bytes in reverse order, so that
// the names it is below are prefixes of it. Bits is the number of bits of
// Name that count.
type NodeKey struct {
	Bits uint32
	Name [256]byte
}

// Small is a reply that does not depend on the length of the question: the
// only name in it that refers to the question is "the name asked for".
type Small struct {
	Head [10]byte
	Len  uint16 // number of bytes used in Data, or Pass
	Data [MaxSmall]byte
}

// Node is a name that exists.
type Node struct {
	NameLen uint16 // length of the name in wire format
	Wild    bool   // there is a wildcard, *.name
	Self    Small  // the reply for this name and a type it has no records of
	Below   Small  // the reply for a name below this one that does not exist
}

// scratch is the kernel side's room to work in, one per CPU: its keys are
// too large for the stack of a BPF program.
type scratch struct {
	q      Question  // the question, key for answers
	rev    NodeKey   // the name backwards, key for nodes
	w      Question  // the question for a wildcard
	starts [4]uint64 // a bit for every byte of the name where a label starts
}
