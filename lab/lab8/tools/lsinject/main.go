// lsinject mirrors the BGP-LS RIB that the lab's FRR speakers
// export into gobgp back into the same gobgp, with one fix-up:
// the node-descriptor AS (TLV 512) is set to the lab AS.
//
// Why this exists (measured in M6, see mvp-m6-result.md): FRR
// 10.7.1 does not emit the optional AS TLV in node descriptors
// for IGP-sourced BGP-LS NLRIs (it sets TLV 512 only for its
// BGP-only-fabric self node), so the descriptors reach gobgp
// with ASN 0. Pola v1.4.0's TED builder silently drops every
// element whose descriptor ASN differs from the configured
// ted.asn, which leaves the TED empty. lsinject re-originates
// the *measured* topology — NLRI descriptors and LS attributes
// are copied from the live RIB unchanged apart from the AS —
// the way a speaker that does emit TLV 512 (e.g. IOS XR, Pola's
// own scenario-test speaker) would have sent it. Re-running
// lsinject syncs the mirror: NLRIs that disappeared from the
// speaker RIB are withdrawn, new ones are added. That is what
// propagates a lab link failure into Pola's TED.
//
// Usage: lsinject [gobgp-grpc-addr] [asn]
package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

const mirrorSourceID = "10.255.0.201"

func setASNs(n *api.NLRI, asn uint32) {
	ls := n.GetLsAddrPrefix()
	if ls == nil {
		return
	}
	w := ls.GetNlri()
	switch {
	case w.GetNode() != nil:
		if d := w.GetNode().GetLocalNode(); d != nil {
			d.Asn = asn
		}
	case w.GetLink() != nil:
		if d := w.GetLink().GetLocalNode(); d != nil {
			d.Asn = asn
		}
		if d := w.GetLink().GetRemoteNode(); d != nil {
			d.Asn = asn
		}
	case w.GetPrefixV6() != nil:
		if d := w.GetPrefixV6().GetLocalNode(); d != nil {
			d.Asn = asn
		}
	case w.GetPrefixV4() != nil:
		if d := w.GetPrefixV4().GetLocalNode(); d != nil {
			d.Asn = asn
		}
	case w.GetSrv6Sid() != nil:
		if d := w.GetSrv6Sid().GetLocalNode(); d != nil {
			d.Asn = asn
		}
	}
}

func transform(p *api.Path, asn uint32) *api.Path {
	q := proto.Clone(p).(*api.Path)
	setASNs(q.GetNlri(), asn)
	for _, a := range q.GetPattrs() {
		if mp := a.GetMpReach(); mp != nil {
			for _, n := range mp.GetNlris() {
				setASNs(n, asn)
			}
		}
	}
	q.SourceAsn = asn
	q.SourceId = mirrorSourceID
	q.Age = nil
	return q
}

func keyOf(p *api.Path) string {
	b, err := proto.Marshal(p.GetNlri())
	if err != nil {
		return ""
	}
	return string(b)
}

func listLS(ctx context.Context, client api.GoBgpServiceClient) ([]*api.Path, error) {
	stream, err := client.ListPath(ctx, &api.ListPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Family:    &api.Family{Afi: api.Family_AFI_LS, Safi: api.Family_SAFI_LS},
	})
	if err != nil {
		return nil, err
	}
	var out []*api.Path
	for {
		resp, err := stream.Recv()
		if err != nil {
			break
		}
		out = append(out, resp.GetDestination().GetPaths()...)
	}
	return out, nil
}

func main() {
	target := "[fd00:99::101]:50051"
	if len(os.Args) > 1 {
		target = os.Args[1]
	}
	asn := uint32(65000)
	if len(os.Args) > 2 {
		v, err := strconv.ParseUint(os.Args[2], 10, 32)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad asn:", err)
			os.Exit(1)
		}
		asn = uint32(v)
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	client := api.NewGoBgpServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	paths, err := listLS(ctx, client)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ListPath:", err)
		os.Exit(1)
	}
	desired := map[string]*api.Path{}
	var mine []*api.Path
	for _, p := range paths {
		if p.GetSourceId() == mirrorSourceID {
			mine = append(mine, p)
			continue
		}
		q := transform(p, asn)
		desired[keyOf(q)] = q
	}
	added, deleted := 0, 0
	mineKeys := map[string]bool{}
	for _, p := range mine {
		k := keyOf(p)
		mineKeys[k] = true
		if _, ok := desired[k]; !ok {
			if _, err := client.DeletePath(ctx, &api.DeletePathRequest{Path: p}); err != nil {
				fmt.Fprintln(os.Stderr, "DeletePath:", err)
				os.Exit(1)
			}
			deleted++
		}
	}
	for k, q := range desired {
		if mineKeys[k] {
			continue
		}
		if _, err := client.AddPath(ctx, &api.AddPathRequest{Path: q}); err != nil {
			fmt.Fprintln(os.Stderr, "AddPath:", err)
			os.Exit(1)
		}
		added++
	}
	fmt.Printf("lsinject: desired=%d added=%d deleted=%d\n", len(desired), added, deleted)
}
