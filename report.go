package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/maxb1906/socle/v2/cli/page"
)

func inventoryDoc(stats []shareStats) *page.Document {
	var rows [][]string
	for _, s := range stats {
		rows = append(rows, []string{s.Name, s.Path, fmt.Sprint(s.Files), human(s.Bytes), fmt.Sprint(s.Protected), fmt.Sprint(s.Deny), fmt.Sprint(s.BroadWrite),
			fmt.Sprint(len(s.Unresolved)), fmt.Sprint(s.Long), fmt.Sprint(s.BadNames), strings.Join(s.ShareBroadWrite, ",")})
	}
	return &page.Document{Title: "Inventaire avant migration", Sections: []page.Section{{ID: "partages", Title: "Partages", Blocks: []page.Block{
		{Table: &page.Table{Headers: []string{"Partage", "Chemin", "Fichiers", "Volume", "Héritage rompu", "Refus", "Écriture large", "SID orphelins", "Chemins > 260", "Noms à risque", "Partage ouvert à"}, Rows: rows}},
		{List: []string{"Détail par élément : artefacts\\anomalies.csv"}}}}}}
}

func compareDoc(byKind map[string]map[string]int) *page.Document {
	var names []string
	for n := range byKind {
		names = append(names, n)
	}
	sort.Strings(names)
	var rows [][]string
	for _, n := range names {
		k := byKind[n]
		rows = append(rows, []string{n, fmt.Sprint(k["missing"]), fmt.Sprint(k["size"]), fmt.Sprint(k["time"]), fmt.Sprint(k["acl"]), fmt.Sprint(k["type"]), fmt.Sprint(k["extra"])})
	}
	return &page.Document{Title: "Comparaison source / destination", Sections: []page.Section{{ID: "ecarts", Title: "Écarts", Blocks: []page.Block{
		{Table: &page.Table{Headers: []string{"Partage", "Manquants", "Tailles", "Dates", "ACL", "Type", "En plus"}, Rows: rows}},
		{List: []string{"Détail : artefacts\\ecarts.csv"}}}}}}
}
