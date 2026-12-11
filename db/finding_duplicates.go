package db

import (
	"database/sql"
	"encoding/json"
	"errors"
)

var ErrInvalidFindingGroup = errors.New("findings must belong to the same task")

// FindingPrimaries returns the grouping identifiers for the selected nodes.
// Findings without an entry are their own primary.
func (d *DB) FindingPrimaries(nodeIDs []int64) (map[int64]int64, error) {
	out := map[int64]int64{}
	if len(nodeIDs) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(nodeIDs)
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT node_id, primary_node_id FROM finding_duplicate_links
		WHERE node_id = ANY(SELECT jsonb_array_elements_text($1::jsonb)::bigint)`, string(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var node, primary int64
		if err := rows.Scan(&node, &primary); err != nil {
			return nil, err
		}
		out[node] = primary
	}
	return out, rows.Err()
}

func (d *DB) SetFindingPrimary(nodeID, targetID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Serialize grouping edits within the exploration. Never place entries from
	// different explorations into the same group, even if the IDs are valid.
	var explorationID int64
	err = tx.QueryRow(`SELECT e.id FROM exploration_nodes n
		JOIN explorations e ON e.id=n.exploration_id
		WHERE n.id=$1 AND n.kind=$2 FOR UPDATE OF e`, nodeID, KindFinding).Scan(&explorationID)
	if err == sql.ErrNoRows {
		return ErrInvalidFindingGroup
	}
	if err != nil {
		return err
	}
	if targetID == 0 {
		if _, err := tx.Exec(`DELETE FROM finding_duplicate_links WHERE node_id=$1`, nodeID); err != nil {
			return err
		}
		return tx.Commit()
	}
	var primaryID int64
	err = tx.QueryRow(`SELECT COALESCE(l.primary_node_id,n.id)
		FROM exploration_nodes n LEFT JOIN finding_duplicate_links l ON l.node_id=n.id
		WHERE n.id=$1 AND n.exploration_id=$2 AND n.kind=$3`, targetID, explorationID, KindFinding).Scan(&primaryID)
	if err == sql.ErrNoRows {
		return ErrInvalidFindingGroup
	}
	if err != nil {
		return err
	}
	if primaryID == nodeID {
		return tx.Commit()
	}
	if _, err := tx.Exec(`UPDATE finding_duplicate_links SET primary_node_id=$2 WHERE primary_node_id=$1`, nodeID, primaryID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO finding_duplicate_links(node_id,primary_node_id) VALUES ($1,$2)
		ON CONFLICT(node_id) DO UPDATE SET primary_node_id=EXCLUDED.primary_node_id`, nodeID, primaryID); err != nil {
		return err
	}
	return tx.Commit()
}
