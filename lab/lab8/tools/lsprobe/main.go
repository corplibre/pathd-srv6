// lsprobe dumps the BGP-LS RIB of a GoBGP v4 daemon through the
// same gRPC ListPath call Pola's TED collector uses, in a stable
// one-line-per-NLRI text form. It exists because the gobgp v3 CLI
// used in the bgpls stage cannot render these NLRIs (and its API
// differs from v4 anyway); the lab's timing scripts grep this
// output to timestamp topology changes.
//
// Usage: lsprobe [gobgp-grpc-addr]   (default [fd00:99::101]:50051)
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func structure(s *api.LsSrv6SIDStructure) string {
	if s == nil {
		return "-"
	}
	return fmt.Sprintf("%d/%d/%d/%d", s.GetLocalBlock(), s.GetLocalNode(), s.GetLocalFunc(), s.GetLocalArg())
}

func nodeID(d *api.LsNodeDescriptor) string {
	if d == nil {
		return "?"
	}
	return d.GetIgpRouterId()
}

func main() {
	target := "[fd00:99::101]:50051"
	if len(os.Args) > 1 {
		target = os.Args[1]
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fmt.Fprintln(os.Stderr, "dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	client := api.NewGoBgpServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// -pola replicates Pola v1.4.0's exact ListPath request and
	// reports, per destination, whether Pola's ConvertToTEDElem
	// gates pass (exactly one path, LS attribute present).
	polaMode := len(os.Args) > 2 && os.Args[2] == "-pola"
	req := &api.ListPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Family:    &api.Family{Afi: api.Family_AFI_LS, Safi: api.Family_SAFI_LS},
	}
	if polaMode {
		req.SortType = api.ListPathRequest_SORT_TYPE_PREFIX
	}
	stream, err := client.ListPath(ctx, req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ListPath:", err)
		os.Exit(1)
	}
	count := 0
	for {
		resp, err := stream.Recv()
		if err != nil {
			break
		}
		if polaMode {
			paths := resp.GetDestination().GetPaths()
			hasLS := false
			asn := uint32(0)
			typ := "?"
			if len(paths) > 0 {
				ls := paths[0].GetNlri().GetLsAddrPrefix()
				if ls != nil {
					typ = ls.GetType().String()
					w := ls.GetNlri()
					switch {
					case w.GetNode() != nil:
						asn = w.GetNode().GetLocalNode().GetAsn()
					case w.GetLink() != nil:
						asn = w.GetLink().GetLocalNode().GetAsn()
					case w.GetPrefixV6() != nil:
						asn = w.GetPrefixV6().GetLocalNode().GetAsn()
					case w.GetSrv6Sid() != nil:
						asn = w.GetSrv6Sid().GetLocalNode().GetAsn()
					}
				}
				for _, a := range paths[0].GetPattrs() {
					if a.GetLs() != nil {
						hasLS = true
					}
				}
			}
			fmt.Printf("GATE paths=%d lsattr=%v type=%s asn=%d\n", len(paths), hasLS, typ, asn)
			continue
		}
		for _, p := range resp.GetDestination().GetPaths() {
			ls := p.GetNlri().GetLsAddrPrefix()
			if ls == nil {
				continue
			}
			var lsAttr *api.LsAttribute
			for _, a := range p.GetPattrs() {
				if l := a.GetLs(); l != nil {
					lsAttr = l
				}
			}
			w := ls.GetNlri()
			switch {
			case w.GetNode() != nil:
				fmt.Printf("NODE id=%s\n", nodeID(w.GetNode().GetLocalNode()))
			case w.GetLink() != nil:
				link := w.GetLink()
				line := fmt.Sprintf("LINK %s -> %s if=%s nbr=%s",
					nodeID(link.GetLocalNode()), nodeID(link.GetRemoteNode()),
					link.GetLinkDescriptor().GetInterfaceAddrIpv6(),
					link.GetLinkDescriptor().GetNeighborAddrIpv6())
				if la := lsAttr.GetLink(); la != nil {
					line += fmt.Sprintf(" igp_metric=%d", la.GetIgpMetric())
					if ex := la.GetSrv6EndXSid(); ex != nil {
						line += fmt.Sprintf(" endx=%s beh=%d struct=%s",
							strings.Join(ex.GetSids(), ","), ex.GetEndpointBehavior(), structure(ex.GetSrv6SidStructure()))
					} else {
						line += " endx=-"
					}
				}
				fmt.Println(line)
			case w.GetPrefixV6() != nil:
				pfx := w.GetPrefixV6()
				fmt.Printf("PREFIX %s %s\n", nodeID(pfx.GetLocalNode()),
					strings.Join(pfx.GetPrefixDescriptor().GetIpReachability(), ","))
			case w.GetSrv6Sid() != nil:
				sid := w.GetSrv6Sid()
				line := fmt.Sprintf("SRV6SID %s sid=%s", nodeID(sid.GetLocalNode()),
					strings.Join(sid.GetSrv6SidInformation().GetSids(), ","))
				if sa := lsAttr.GetSrv6Sid(); sa != nil {
					line += fmt.Sprintf(" beh=%d struct=%s",
						sa.GetSrv6EndpointBehavior().GetEndpointBehavior(), structure(sa.GetSrv6SidStructure()))
				}
				fmt.Println(line)
			default:
				fmt.Printf("OTHER type=%v\n", ls.GetType())
			}
			count++
		}
	}
	fmt.Fprintf(os.Stderr, "total=%d\n", count)
}
