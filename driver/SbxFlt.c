/*
 * SbxFlt.c - Minimal WDK File System Minifilter skeleton for sbx (P3.4).
 *
 * Mirrors the wire protocol defined in `crates/sbx-core/src/driver_proto.rs`.
 * Requires the Windows Driver Kit (WDK) and a code-signing certificate
 * (or test-signing mode inside a dedicated Windows VM) to build and load.
 */

#include <fltKernel.h>
#include <dontuse.h>

#define SBXFLT_PORT_NAME        L"\\SbxFltPort"
#define SBXFLT_PROTO_MAGIC      0x46584253u /* "SBXF" little-endian */
#define SBXFLT_PROTO_VERSION    1
#define SBXFLT_MAX_PATH_CHARS   512

enum SbxFilterOp {
    SbxOpCreateOrOpen   = 1,
    SbxOpSetInformation = 2,
    SbxOpDelete         = 3,
};

enum SbxFilterAction {
    SbxActionAllow    = 0,
    SbxActionDeny     = 1,
    SbxActionRedirect = 2,
};

#pragma pack(push, 1)
typedef struct _SBX_POLICY_REQUEST {
    ULONG  Magic;
    USHORT Version;
    UCHAR  Op;
    UCHAR  Reserved;
    ULONG  Pid;
    ULONG  DesiredAccess;
    ULONG  Disposition;
    ULONG  Options;
    ULONG  PathBytes;
    WCHAR  Path[SBXFLT_MAX_PATH_CHARS];
} SBX_POLICY_REQUEST, *PSBX_POLICY_REQUEST;

typedef struct _SBX_POLICY_RESPONSE {
    ULONG  Magic;
    USHORT Version;
    UCHAR  Action;
    UCHAR  Reserved;
    ULONG  PathBytes;
    WCHAR  RedirectPath[SBXFLT_MAX_PATH_CHARS];
} SBX_POLICY_RESPONSE, *PSBX_POLICY_RESPONSE;
#pragma pack(pop)

static PFLT_FILTER gFilterHandle = NULL;
static PFLT_PORT   gServerPort   = NULL;
static PFLT_PORT   gClientPort   = NULL;

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);
NTSTATUS SbxFltUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
FLT_PREOP_CALLBACK_STATUS SbxFltPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_PREOP_CALLBACK_STATUS SbxFltPreSetInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

static const FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE,          0, SbxFltPreCreate,  NULL },
    { IRP_MJ_SET_INFORMATION, 0, SbxFltPreSetInfo, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION gRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    gCallbacks,
    SbxFltUnload,
    NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL
};

static NTSTATUS SbxFltConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;
    gClientPort = ClientPort;
    return STATUS_SUCCESS;
}

static VOID SbxFltDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gClientPort != NULL) {
        FltCloseClientPort(gFilterHandle, &gClientPort);
        gClientPort = NULL;
    }
}

static FLT_PREOP_CALLBACK_STATUS SbxFltQueryPolicy(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ UCHAR Op,
    _In_ ULONG DesiredAccess,
    _In_ ULONG Disposition,
    _In_ ULONG Options)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    SBX_POLICY_REQUEST req;
    SBX_POLICY_RESPONSE resp;
    ULONG replyLen = sizeof(resp);
    LARGE_INTEGER timeout;

    if (gClientPort == NULL || Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status) || nameInfo->Name.Length > sizeof(req.Path)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RtlZeroMemory(&req, sizeof(req));
    req.Magic = SBXFLT_PROTO_MAGIC;
    req.Version = SBXFLT_PROTO_VERSION;
    req.Op = Op;
    req.Pid = HandleToUlong(PsGetCurrentProcessId());
    req.DesiredAccess = DesiredAccess;
    req.Disposition = Disposition;
    req.Options = Options;
    req.PathBytes = nameInfo->Name.Length;
    RtlCopyMemory(req.Path, nameInfo->Name.Buffer, nameInfo->Name.Length);
    FltReleaseFileNameInformation(nameInfo);

    RtlZeroMemory(&resp, sizeof(resp));
    timeout.QuadPart = -5 * 1000 * 1000 * 10; /* 5 seconds */

    status = FltSendMessage(
        gFilterHandle,
        &gClientPort,
        &req,
        FIELD_OFFSET(SBX_POLICY_REQUEST, Path) + req.PathBytes,
        &resp,
        &replyLen,
        &timeout);
    if (!NT_SUCCESS(status) || resp.Magic != SBXFLT_PROTO_MAGIC || resp.Version != SBXFLT_PROTO_VERSION) {
        /* Fail open during initial bring-up; switch to STATUS_ACCESS_DENIED for enforcement. */
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (resp.Action == SbxActionDeny) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (resp.Action == SbxActionRedirect && resp.PathBytes > 0 && resp.PathBytes <= sizeof(resp.RedirectPath)) {
        UNICODE_STRING target;
        target.Length = (USHORT)resp.PathBytes;
        target.MaximumLength = (USHORT)resp.PathBytes;
        target.Buffer = resp.RedirectPath;
        status = IoReplaceFileObjectName(Data->Iopb->TargetFileObject, target.Buffer, target.Length);
        if (NT_SUCCESS(status)) {
            Data->IoStatus.Status = STATUS_REPARSE;
            Data->IoStatus.Information = IO_REPARSE;
            return FLT_PREOP_COMPLETE;
        }
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS SbxFltPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    ULONG disp = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
    ULONG opts = Data->Iopb->Parameters.Create.Options & 0x00FFFFFF;
    ULONG access = Data->Iopb->Parameters.Create.SecurityContext != NULL
        ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
        : 0;
    return SbxFltQueryPolicy(Data, SbxOpCreateOrOpen, access, disp, opts);
}

FLT_PREOP_CALLBACK_STATUS SbxFltPreSetInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    FILE_INFORMATION_CLASS cls = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    UCHAR op = (cls == FileDispositionInformation || cls == (FILE_INFORMATION_CLASS)64)
        ? SbxOpDelete
        : SbxOpSetInformation;
    return SbxFltQueryPolicy(Data, op, 0, 0, 0);
}

NTSTATUS SbxFltUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (gServerPort != NULL) {
        FltCloseCommunicationPort(gServerPort);
        gServerPort = NULL;
    }
    if (gFilterHandle != NULL) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES oa;
    PSECURITY_DESCRIPTOR sd = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    status = FltRegisterFilter(DriverObject, &gRegistration, &gFilterHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilterHandle);
        return status;
    }

    RtlInitUnicodeString(&portName, SBXFLT_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);

    status = FltCreateCommunicationPort(
        gFilterHandle,
        &gServerPort,
        &oa,
        NULL,
        SbxFltConnect,
        SbxFltDisconnect,
        NULL,
        1);
    FltFreeSecurityDescriptor(sd);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilterHandle);
        return status;
    }

    status = FltStartFiltering(gFilterHandle);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gServerPort);
        FltUnregisterFilter(gFilterHandle);
        return status;
    }

    return STATUS_SUCCESS;
}
