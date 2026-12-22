{% if flag?(:linux) %}
  require "c/sys/socket"
  require "c/sys/uio"
{% end %}

module QUIC
  # Sends datagrams in groups: Linux takes many of one size for one address in
  # a single call (UDP_SEGMENT, "GSO"), and that call is most of what sending
  # costs. Elsewhere, or when the kernel can't, each goes on its own.
  # :nodoc:
  class Batch
    # The kernel takes 64, and no more bytes than an IP packet holds.
    MAX_DATAGRAMS = 32

    @datagrams = [] of Bytes
    @address : Socket::IPAddress?

    # Set *grouping* to false where `Batch.grouping?` is.
    def initialize(@socket : UDPSocket, @grouping : Bool)
    end

    # Takes a datagram, to be sent by the next `flush` at the latest. It must
    # not change until then.
    def add(datagram : Bytes, address : Socket::IPAddress) : Nil
      flush unless @datagrams.empty? || fits?(datagram, address)
      @address = address
      @datagrams << datagram
      # nothing can follow a smaller one
      flush if !@grouping || datagram.size < @datagrams.first.size || @datagrams.size == MAX_DATAGRAMS
    end

    def flush : Nil
      return if @datagrams.empty?
      address = @address || return
      return if @datagrams.size > 1 && send_group(address)
      @datagrams.each { |datagram| send(datagram, address) }
    ensure
      @datagrams.clear
    end

    private def fits?(datagram : Bytes, address : Socket::IPAddress) : Bool
      datagram.size <= @datagrams.first.size && address == @address
    end

    private def send(datagram : Bytes, address : Socket::IPAddress) : Nil
      @socket.send(datagram, to: address)
    rescue IO::Error
      # nothing to do about a datagram that cannot leave: the peer's
      # acknowledgements, or their absence, are what counts
    end

    {% if flag?(:linux) %}
      private UDP_SEGMENT = 103
      # struct cmsghdr, and an UInt16 padded to a word, as the kernel aligns them
      private CONTROL_HEADER = sizeof(LibC::Cmsghdr)
      private CONTROL_SPACE  = CONTROL_HEADER + sizeof(Pointer(Void))

      # Whether the kernel takes groups on *socket*. One that does not know
      # them (before 4.18) would send a group as a single datagram.
      def self.grouping?(socket : UDPSocket) : Bool
        size = 0
        length = LibC::SocklenT.new(sizeof(Int32))
        LibC.getsockopt(socket.fd, LibC::IPPROTO_UDP, UDP_SEGMENT, pointerof(size).as(Void*), pointerof(length)) == 0
      end

      # False when the kernel did not take them.
      private def send_group(address : Socket::IPAddress) : Bool
        vectors = uninitialized LibC::Iovec[MAX_DATAGRAMS]
        @datagrams.each_with_index do |datagram, i|
          vectors[i] = LibC::Iovec.new(iov_base: datagram.to_unsafe.as(Void*), iov_len: datagram.size)
        end

        control = StaticArray(UInt64, 4).new(0_u64)
        bytes = control.to_unsafe.as(UInt8*)
        header = bytes.as(LibC::Cmsghdr*)
        header.value.cmsg_len = CONTROL_HEADER + sizeof(UInt16)
        header.value.cmsg_level = LibC::IPPROTO_UDP
        header.value.cmsg_type = UDP_SEGMENT
        (bytes + CONTROL_HEADER).as(UInt16*).value = @datagrams.first.size.to_u16

        message = LibC::Msghdr.new
        message.msg_name = address.to_unsafe.as(Void*)
        message.msg_namelen = address.size
        message.msg_iov = vectors.to_unsafe
        message.msg_iovlen = @datagrams.size
        message.msg_control = bytes.as(Void*)
        message.msg_controllen = CONTROL_SPACE

        return true if LibC.sendmsg(@socket.fd, pointerof(message), 0) >= 0
        # the way to this address can't take them: a small MTU, a device that
        # leaves checksums to the kernel
        @grouping = false if Errno.value.in?(Errno::EINVAL, Errno::EMSGSIZE, Errno::EIO, Errno::EOPNOTSUPP)
        false
      end
    {% else %}
      def self.grouping?(socket : UDPSocket) : Bool
        false
      end

      private def send_group(address : Socket::IPAddress) : Bool
        false
      end
    {% end %}
  end
end
