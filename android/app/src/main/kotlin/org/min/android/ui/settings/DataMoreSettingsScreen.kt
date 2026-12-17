// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

// TASK-813: "More" is gone. Its size limits and the slow-download question
// stand in "Data and storage" (DataStorageSettingsScreen.kt), the way files
// go through a mail node in Network → Nodes (NodesGroup.kt). The file is
// empty and waits to be deleted: deleting a file is asked first.
