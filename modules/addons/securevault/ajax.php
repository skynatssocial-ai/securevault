<?php
/**
 * Secure Ticket Vault - ajax.php
 *
 * Called from both the admin-area and client-area widgets. Access control:
 *   - Admin: active logged-in staff (tbladmins.disabled = 0) who is either
 *     a Full Administrator (roleid = 1), assigned/flagged to the ticket
 *     (tbltickets.flag), or assigned to the ticket's department
 *     (tbltickets.did in tbladmins.supportdepts).
 *   - Client: logged-in client whose userid owns the ticket (and, for
 *     legacy sub-accounts, holds the 'tickets' contact permission).
 *
 * All responses are JSON: {"success": bool, ...}
 */

// Bootstrap WHMCS. Path is: modules/addons/securevault/ajax.php -> root/init.php
require_once __DIR__ . '/../../../init.php';
require_once __DIR__ . '/lib/Vault.php';

use SecureVault\Vault;
use WHMCS\Database\Capsule;

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

function sv_respond($data, $statusCode = 200)
{
    if ($statusCode !== 200) {
        http_response_code($statusCode);
    }
    echo json_encode($data);
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    sv_respond(['success' => false, 'message' => 'Method not allowed.'], 405);
}

$action = $_POST['action'] ?? '';
if (!in_array($action, ['list', 'add', 'reveal', 'delete'], true)) {
    sv_respond(['success' => false, 'message' => 'Unknown action.'], 400);
}

// ---------------------------------------------------------------
// Determine caller session status
// ---------------------------------------------------------------

$isAdmin = isset($_SESSION['adminid']) && (int) $_SESSION['adminid'] > 0;
$isClient = isset($_SESSION['uid']) && (int) $_SESSION['uid'] > 0;

if (!$isAdmin && !$isClient) {
    sv_respond(['success' => false, 'message' => 'Not authenticated.'], 401);
}

// Fail-closed CSRF validation on all vault endpoints (list, add, reveal, delete)
$token = is_string($_POST['token'] ?? null) ? $_POST['token'] : '';
if (!class_exists('\WHMCS\Session\Token') || !\WHMCS\Session\Token::validate($token)) {
    sv_respond(['success' => false, 'message' => 'CSRF verification failed.'], 403);
}

// ---------------------------------------------------------------
// Resolve the ticket id. Both the admin and client widgets now send the
// real internal id (tbltickets.id) directly - the client widget's copy of
// it was itself resolved server-side, in hooks.php, from the ticket's
// tid+c via the ClientAreaPageViewTicket hook, rather than trusted from
// anything parsed out of the browser URL. We still never trust this value
// blindly: the ownership check right below is the actual security
// boundary, since a client could in principle tamper with the posted
// value in devtools.
// ---------------------------------------------------------------

$ticketId = isset($_POST['ticketid']) ? (int) $_POST['ticketid'] : 0;

// ---------------------------------------------------------------
// Authorization Checkers
// ---------------------------------------------------------------

function sv_find_ticket($ticketId)
{
    if ($ticketId <= 0) {
        return null;
    }
    return Capsule::table('tbltickets')->where('id', $ticketId)->first();
}

function sv_client_owns_ticket($ticket, $clientId)
{
    if (!$ticket || $clientId <= 0) {
        return false;
    }
    // tbltickets.userid = 0 for tickets opened by non-clients/guests.
    if ((int) $ticket->userid <= 0 || (int) $ticket->userid !== (int) $clientId) {
        return false;
    }

    // Enforce legacy sub-account contact ticket permission if logged in as a contact
    if (!empty($_SESSION['cid'])) {
        $contact = Capsule::table('tblcontacts')
            ->where('id', (int) $_SESSION['cid'])
            ->where('userid', (int) $clientId)
            ->first();
        if (!$contact || empty($contact->subaccount)) {
            return false;
        }
        $perms = array_filter(array_map('trim', explode(',', (string) ($contact->permissions ?? ''))));
        if (!in_array('tickets', $perms, true)) {
            return false;
        }
    }

    return true;
}

function sv_admin_has_ticket_access($ticket, $adminId)
{
    if (!$ticket || $adminId <= 0) {
        return false;
    }
    $admin = Capsule::table('tbladmins')->where('id', $adminId)->first();
    if (!$admin || !empty($admin->disabled)) {
        return false;
    }

    // Full Administrators (role ID 1) bypass department restrictions in WHMCS
    if ((int) $admin->roleid === 1) {
        return true;
    }

    // Staff member explicitly assigned/flagged to this ticket
    if (isset($ticket->flag) && (int) $ticket->flag === (int) $adminId) {
        return true;
    }

    // In WHMCS, tbltickets.did holds the department ID and tbladmins.supportdepts
    // holds a comma-separated list of assigned department IDs.
    $ticketDeptId = $ticket->did ?? ($ticket->deptid ?? null);
    if ($ticketDeptId === null || $ticketDeptId === '') {
        return false;
    }

    $assignedDepts = array_filter(
        array_map('trim', explode(',', (string) ($admin->supportdepts ?? ''))),
        function ($d) {
            return $d !== '';
        }
    );

    return in_array((string) $ticketDeptId, $assignedDepts, true);
}

if (!$ticketId && $action !== 'reveal' && $action !== 'delete') {
    sv_respond(['success' => false, 'message' => 'Missing or invalid ticket reference.'], 400);
}

// Determine target ticket ID to check authorization for this request
$targetTicketId = $ticketId;
if (in_array($action, ['reveal', 'delete'], true)) {
    $entryId = (int) ($_POST['id'] ?? 0);
    $entryTicketId = $entryId > 0 ? Vault::getTicketIdForEntry($entryId) : null;
    if (!$entryTicketId) {
        sv_respond(['success' => false, 'message' => 'Entry not found or not authorized.'], 403);
    }
    $targetTicketId = $entryTicketId;
}

$ticketObj = sv_find_ticket($targetTicketId);
if (!$ticketObj) {
    if (in_array($action, ['reveal', 'delete'], true)) {
        sv_respond(['success' => false, 'message' => 'Entry not found or not authorized.'], 403);
    }
    sv_respond(['success' => false, 'message' => 'Ticket not found or not authorized.'], 403);
}

// Normalize IDs to internal tbltickets.id
$targetTicketId = (int) $ticketObj->id;
if ($ticketId) {
    $ticketId = (int) $ticketObj->id;
}

// Run authorization check: user must be authorized either as a client owning the ticket, OR as an admin
$clientAuthorized = $isClient && sv_client_owns_ticket($ticketObj, (int) $_SESSION['uid']);
$adminAuthorized = $isAdmin && sv_admin_has_ticket_access($ticketObj, (int) $_SESSION['adminid']);

if (!$clientAuthorized && !$adminAuthorized) {
    if (in_array($action, ['reveal', 'delete'], true)) {
        sv_respond(['success' => false, 'message' => 'Entry not found or not authorized.'], 403);
    }
    sv_respond(['success' => false, 'message' => 'Ticket not found or not authorized.'], 403);
}

// Disallow all vault operations on closed tickets
if (strtolower((string) ($ticketObj->status ?? '')) === 'closed') {
    sv_respond(['success' => false, 'message' => 'This ticket is closed. Vault data is disabled for closed tickets.'], 403);
}

// ---------------------------------------------------------------
// Establish Caller Identity
// ---------------------------------------------------------------
$callerType = $adminAuthorized ? 'admin' : 'client';
$callerId = $adminAuthorized ? (int) $_SESSION['adminid'] : (int) $_SESSION['uid'];
$callerName = null;

if ($adminAuthorized) {
    $admin = Capsule::table('tbladmins')->where('id', $callerId)->first();
    $callerName = $admin ? trim($admin->firstname . ' ' . $admin->lastname) : 'Staff';
} else {
    $client = Capsule::table('tblclients')->where('id', $callerId)->first();
    $callerName = $client ? trim($client->firstname . ' ' . $client->lastname) : 'Client';
}

// ---------------------------------------------------------------
// Actions
// ---------------------------------------------------------------

switch ($action) {

    case 'list':
        $entries = Vault::listEntries($targetTicketId);
        sv_respond([
            'success' => true,
            'entries' => array_map(function ($e) {
                return [
                    'id' => (int) $e->id,
                    'label' => $e->label,
                    'entry_type' => $e->entry_type,
                    'added_by_type' => $e->added_by_type,
                    'added_by_name' => $e->added_by_name,
                ];
            }, $entries->all()),
        ]);
        break;

    case 'add':
        $label = is_string($_POST['label'] ?? null) ? $_POST['label'] : '';
        $value = is_string($_POST['value'] ?? null) ? $_POST['value'] : '';

        try {
            $newId = Vault::addEntry($targetTicketId, $label, $value, $callerType, $callerId, $callerName);
            if (function_exists('logActivity')) {
                logActivity("SecureVault: {$callerType} #{$callerId} added entry #{$newId} to ticket #{$targetTicketId}");
            }
            sv_respond(['success' => true]);
        } catch (\InvalidArgumentException $e) {
            sv_respond(['success' => false, 'message' => $e->getMessage()], 400);
        } catch (\Exception $e) {
            sv_respond(['success' => false, 'message' => 'Failed to save entry.'], 500);
        }
        break;

    case 'reveal':
        $entryId = (int) ($_POST['id'] ?? 0);
        $data = Vault::revealEntry($entryId, $targetTicketId);
        if (!$data) {
            sv_respond(['success' => false, 'message' => 'Entry not found or not authorized.'], 403);
        }
        if ($data['value'] === null) {
            sv_respond(['success' => false, 'message' => 'Decryption failed.'], 500);
        }
        if (function_exists('logActivity')) {
            logActivity("SecureVault: {$callerType} #{$callerId} revealed entry #{$entryId} on ticket #{$targetTicketId}");
        }
        sv_respond(['success' => true, 'value' => $data['value']]);
        break;

    case 'delete':
        $entryId = (int) ($_POST['id'] ?? 0);
        Vault::deleteEntry($entryId);
        if (function_exists('logActivity')) {
            logActivity("SecureVault: {$callerType} #{$callerId} deleted entry #{$entryId} from ticket #{$targetTicketId}");
        }
        sv_respond(['success' => true]);
        break;

    default:
        sv_respond(['success' => false, 'message' => 'Unknown action.'], 400);
}
