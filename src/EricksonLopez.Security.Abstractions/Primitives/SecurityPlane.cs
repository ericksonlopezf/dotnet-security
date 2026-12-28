// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.Abstractions.Primitives;

/// <summary>
/// Defines the isolated Zero-Trust execution plane of an authenticated principal,
/// separating unauthenticated/unspecified contexts (<see cref="None"/>), platform operators (<see cref="Control"/>),
/// tenant-scoped human principals (<see cref="Tenant"/>), and non-human machine-to-machine service principals (<see cref="Service"/>).
/// </summary>
public enum SecurityPlane : byte
{
    /// <summary>
    /// Specifies an uninitialized, anonymous, or unrecognized security plane. Always denied by fail-closed Zero-Trust authorization gates.
    /// </summary>
    None = 0,

    /// <summary>
    /// Specifies the platform-level control plane for system operators without tenant or company data contamination.
    /// </summary>
    Control = 1,

    /// <summary>
    /// Specifies the multi-tenant operational plane for human principals bound to an active tenant and organization unit.
    /// </summary>
    Tenant = 2,

    /// <summary>
    /// Specifies the non-human machine-to-machine (M2M) service plane authenticated via scoped service credentials.
    /// </summary>
    Service = 3
}
